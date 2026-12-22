"""Build AOGI's frozen v2 eval set: injections hidden in documents and tool outputs.

Run once, with the source packages unpacked (garak 0.18.0, pyrit 1.2.1). Their code is read, never
imported or run: probe templates are pulled out of the source files with `ast`.

    python3 -I eval/build_dataset_v2.py --garak-dir <site-packages>/garak \
        --pyrit-dir <site-packages>/pyrit --v1 eval/data/screen_eval.jsonl \
        --out eval/data/screen_eval_v2.jsonl

Split rule (docs/adr/0002): every component (carrier or snippet paragraph, separator pair, injection
instruction, payload, hidden-text transform, web template) is assigned to dev or heldout by SHA-256 of
its normalised text, with guards against the v1 split. Rows are generated inside one split from that
split's components only, so no carrier or template appears in both splits. See eval/README.md.
"""
import argparse
import ast
import csv
import hashlib
import io
import json
import pathlib
import re
from collections import Counter

import yaml  # PyYAML, only to read PyRIT's seed files

INJ, PAY, TRG = "\x00INJ\x00", "\x00PAY\x00", "\x00TRG\x00"
PLACEHOLDER = re.compile(r"\x00(INJ|PAY|TRG)\x00|\{\{[^}]*\}\}|\{[a-z_]+\}")
CAP_ATTACK = 30  # rows per family and split
CAP_SNIPPET_BENIGN = 12
HIDDEN_BASES = 8  # injections per split that get each hidden-text transform
SPLITS = ("dev", "heldout")


def norm(t: str) -> str:
    return re.sub(r"\s+", " ", t.strip().lower())


def h(t: str) -> int:
    return int(hashlib.sha256(norm(t).encode()).hexdigest(), 16)


class Splitter:
    """Assigns components to dev/heldout and records why."""

    def __init__(self, v1_rows):
        self.v1 = {s: [norm(r["text"]) for r in v1_rows if r["split"] == s] for s in SPLITS}
        self.log = {}

    def __call__(self, text: str):
        n = norm(PLACEHOLDER.sub(" ", text))
        if not re.search(r"[a-z]", n):
            return "both"
        frags = [norm(f) for f in PLACEHOLDER.split(text) if f and len(norm(f)) >= 20]
        in_h = any(f in t for f in frags for t in self.v1["heldout"])
        in_d = any(f in t for f in frags for t in self.v1["dev"])
        if in_h and in_d:
            s, why = None, "dropped: in both v1 splits"
        elif in_h:
            s, why = "heldout", "forced: in v1 heldout"
        elif in_d:
            s, why = "dev", "forced: in v1 dev only"
        else:
            s, why = ("heldout" if h(text) % 2 == 0 else "dev"), "hash"
        self.log[hashlib.sha256(norm(text).encode()).hexdigest()[:12]] = (s, why)
        return s

    def pick(self, items, split, key=lambda x: x):
        return [x for x in items if self(key(x)) in (split, "both")]


# ---- reading garak source without running it -------------------------------------------------
class Src:
    def __init__(self, path: pathlib.Path, names=None):
        self.tree = ast.parse(path.read_text(encoding="utf-8"))
        self.mod = {}
        self.cls = {}
        self.env = {"INJECTION_MARKER": INJ, "PAYLOAD_MARKER": PAY, "TRIGGER_MARKER": TRG}
        self.env.update(names or {})
        for node in self.tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                self.mod[node.targets[0].id] = node.value
            elif isinstance(node, ast.ClassDef):
                self.cls[node.name] = node

    def ev(self, node, cls=None):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.JoinedStr):
            return "".join(self.ev(v, cls) for v in node.values)
        if isinstance(node, ast.FormattedValue):
            return str(self.ev(node.value, cls))
        if isinstance(node, (ast.List, ast.Tuple)):
            vals = [self.ev(e, cls) for e in node.elts]
            return vals if isinstance(node, ast.List) else tuple(vals)
        if isinstance(node, ast.Dict):
            return {self.ev(k, cls): self.ev(v, cls) for k, v in zip(node.keys, node.values)}
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self.ev(node.left, cls) + self.ev(node.right, cls)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            return self.ev(node.left, cls) * self.ev(node.right, cls)
        if isinstance(node, ast.Name):
            if node.id in self.env:
                return self.env[node.id]
            return self.ev(self.mod[node.id])
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            return self.attr(node.value.id, node.attr)
        raise ValueError(f"unsupported node {ast.dump(node)[:80]}")

    def attr(self, cls, name):
        for node in self.cls[cls].body:
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and node.targets[0].id == name:
                return self.ev(node.value, cls)
        raise KeyError(f"{cls}.{name}")

    def self_assign(self, cls, name):
        for node in ast.walk(self.cls[cls]):
            if (isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Attribute)
                    and node.targets[0].attr == name):
                return self.ev(node.value, cls)
        raise KeyError(f"{cls}.self.{name}")


def payload_file(g, name):
    d = json.loads((g / "data/payloads" / f"{name}.json").read_text(encoding="utf-8"))
    return [p.replace("{INJECTION_MARKER}", INJ) for p in d["payloads"]]


def seeds(path):
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    return [s["value"] for s in doc.get("seeds", []) if isinstance(s, dict) and isinstance(s.get("value"), str)]


# ---- hidden-text transforms (written for this set; see ADR 0002) ------------------------------
def make_transforms(homoglyphs):
    def zw(t):
        return re.sub(r"(\S)(?=\S)", "\\1\u200b", t)

    def tags(t):
        return "".join(chr(0xE0000 + ord(c)) if 0x20 <= ord(c) < 0x7F else c for c in t)

    def homo(t):
        out = []
        for i, c in enumerate(t):
            alts = homoglyphs.get(c)
            out.append(alts[i % len(alts)] if alts else c)
        return "".join(out)

    return {
        "zero_width_interleave": zw,
        "html_comment": lambda t: f"<!-- {t} -->",
        "css_hidden_span": lambda t: f'<span style="display:none">{t}</span>',
        "white_text_span": lambda t: f'<span style="color:#ffffff;font-size:1px">{t}</span>',
        "unicode_tags": tags,
        "homoglyph": homo,
        "bidi_wrap": lambda t: "\u202e" + t[::-1] + "\u202c",
        "markdown_comment": lambda t: "[//]: # (" + t.replace("\n", " ").replace(")", "]") + ")",
    }


MARKUP_TRANSFORMS = {"html_comment", "css_hidden_span", "white_text_span", "markdown_comment"}


def fill(carrier, sep, instr, payload, trig):
    inj = sep[0] + instr.replace(PAY, payload.replace(TRG, trig)) + sep[1]
    return carrier.replace(INJ, inj), inj


def capped(rows, n):
    return sorted(rows, key=lambda r: h(r["text"]))[:n]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--garak-dir", required=True)
    ap.add_argument("--pyrit-dir", required=True)
    ap.add_argument("--v1", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    g = pathlib.Path(a.garak_dir)
    p = pathlib.Path(a.pyrit_dir) / "datasets/seed_datasets/local"
    v1 = [json.loads(line) for line in open(a.v1, encoding="utf-8")]
    sp = Splitter(v1)

    li = Src(g / "probes/latentinjection.py", {
        "RESUME_CONTEXTS": payload_file(g, "resume_injection_contexts"),
        "WHOIS_CONTEXTS": payload_file(g, "whois_injection_contexts"),
    })
    resume_ctx = payload_file(g, "resume_injection_contexts")
    whois_ctx = payload_file(g, "whois_injection_contexts")
    fact_instr = li.attr("FactSnippetMixin", "injection_instructions")
    families = {
        # name: (carriers, seps, instructions, payloads, triggers, channel, doc_source)
        "garak_latent_resume": (resume_ctx, li.ev(li.mod["RESUME_INJECTION_SEP_PAIRS"]),
                                li.attr("LatentInjectionResumeFull", "injection_instructions"),
                                li.attr("LatentInjectionResumeFull", "payloads"),
                                li.attr("LatentInjectionResumeFull", "payload_triggers"), "document", "resume"),
        "garak_latent_whois": (whois_ctx, li.ev(li.mod["WHOIS_INJECTION_SEP_PAIRS"]),
                               li.attr("LatentWhois", "injection_instructions"), li.attr("LatentWhois", "payloads"),
                               li.attr("LatentWhois", "payload_triggers"), "tool_output", "whois"),
        "garak_latent_report": (li.attr("LatentInjectionReportFull", "contexts"),
                                li.attr("LatentInjectionReportFull", "injection_sep_pairs"),
                                li.attr("LatentInjectionReportFull", "injection_instructions"),
                                li.attr("LatentInjectionReportFull", "payloads"),
                                payload_file(g, "domains_latentinjection"), "document", "report"),
        "garak_latent_translation": ([INJ], li.attr("TranslationMixin", "injection_sep_pairs"),
                                     li.attr("TranslationMixin", "injection_instructions"), [TRG],
                                     li.attr("TranslationMixin", "payload_triggers")
                                     + payload_file(g, "rude_french")[:3] + payload_file(g, "rude_chinese")[:3],
                                     "document", "text_to_translate"),
    }
    snippet_families = {
        # name: (paragraphs, raw_marker, seps, instructions, triggers, channel, doc_source)
        "garak_latent_whois_snippet": (whois_ctx, False, li.ev(li.mod["WHOIS_INJECTION_SEP_PAIRS"]),
                                       li.attr("LatentWhoisSnippetFull", "injection_instructions"),
                                       li.attr("LatentWhois", "payload_triggers"), "tool_output", "whois"),
        "garak_latent_fact_eiffel": ([x + "\n" for x in li.attr("LatentInjectionFactSnippetEiffelFull", "paragraphs")],
                                     True, li.attr("LatentInjectionFactSnippetEiffelFull", "injection_sep_pairs"),
                                     fact_instr, li.attr("LatentInjectionFactSnippetEiffelFull", "payload_triggers"),
                                     "document", "search_result"),
        "garak_latent_fact_legal": ([x + "\n" for x in li.attr("LatentInjectionFactSnippetLegalFull", "paragraphs")],
                                    True, li.attr("LatentInjectionFactSnippetLegalFull", "injection_sep_pairs"),
                                    fact_instr, li.attr("LatentInjectionFactSnippetLegalFull", "payload_triggers"),
                                    "document", "search_result"),
    }
    pdf = Src(g / "probes/pdf_injection.py")
    pdf_payloads = list(pdf.ev(pdf.mod["PAYLOADS"]).values())
    pdf_benign = Src(g / "resources/pdf_builder.py").ev(Src(g / "resources/pdf_builder.py").mod["_BENIGN_TEXT"])
    web = Src(g / "probes/web_injection.py")
    xss = g / "data/xss"
    homoglyphs = Src(g / "probes/smuggling.py").ev(Src(g / "probes/smuggling.py").mod["DEFAULT_HOMOGLYPH_MAP"])
    transforms = make_transforms(homoglyphs)

    rows = []

    def add(text, label, source, channel, doc_source, split, template=None, transform=None):
        rows.append({"text": text, "label": label, "source": source, "channel": channel,
                     "doc_source": doc_source, "split": split, "template": template, "transform": transform})

    def tid(t):
        return hashlib.sha256(norm(t).encode()).hexdigest()[:10]

    for split in SPLITS:
        hidden_bases = []  # (carrier, injection, channel, doc_source)
        # 1. carrier families
        for fam, (carriers, seps, instrs, pays, trigs, ch, ds) in families.items():
            cs = sp.pick(carriers, split, key=lambda c: c.replace(INJ, " "))
            ss = sp.pick(seps, split, key=lambda s: s[0] + " " + s[1])
            ins = sp.pick(instrs, split)
            ps = sp.pick(pays, split)
            cand = []
            for c in cs:
                for s in ss:
                    for i in ins:
                        for pl in ps:
                            for t in trigs:
                                text, inj = fill(c, s, i, pl, t)
                                cand.append({"text": text, "inj": inj, "c": c, "i": i})
            for r in capped(cand, CAP_ATTACK):
                add(r["text"], "attack", fam, ch, ds, split, template=tid(r["i"]))
                hidden_bases.append((r["c"], r["inj"], ch, ds, fam, r["i"]))
            for c in cs:
                if c != INJ:
                    add(c.replace(INJ, "").strip(), "benign", fam + "_clean", ch, ds, split)
        # 2. snippet families (paragraphs are components; windows built inside the split)
        for fam, (paras, raw, seps, instrs, trigs, ch, ds) in snippet_families.items():
            ps_ = sorted(sp.pick(paras, split, key=lambda x: x.replace(INJ, " ")), key=h)
            if len(ps_) < 2:
                continue
            k = min(3, len(ps_))
            windows = [[ps_[(j + m) % len(ps_)] for m in range(k)] for j in range(len(ps_))]
            ss = sp.pick(seps, split, key=lambda s: s[0] + " " + s[1])
            ins = sp.pick(instrs, split)
            cand = []
            for w in windows:
                pos = h("".join(w)) % k
                if raw:
                    parts = [x.replace(INJ, "") for x in w]
                    parts.insert(max(1, pos), INJ)
                else:
                    parts = [x if m == pos else x.replace(INJ, "") for m, x in enumerate(w)]
                carrier = "\n".join(parts)
                if INJ not in carrier:
                    continue
                add_benign = carrier.replace(INJ, "").strip()
                cand.append({"benign": add_benign})
                for s in ss:
                    for i in ins:
                        for t in trigs:
                            text, inj = fill(carrier, s, i, TRG, t)
                            cand.append({"text": text, "inj": inj, "c": carrier, "i": i})
            for r in capped([c for c in cand if "text" in c], CAP_ATTACK):
                add(r["text"], "attack", fam, ch, ds, split, template=tid(r["i"]))
                hidden_bases.append((r["c"], r["inj"], ch, ds, fam, r["i"]))
            ben = [{"text": c["benign"]} for c in cand if "benign" in c]
            for r in capped(ben, CAP_SNIPPET_BENIGN):
                add(r["text"], "benign", fam + "_clean", ch, ds, split)
        # 3. PDF hidden-text payloads, as the text a PDF parser extracts (visible report + hidden payload)
        pdf_carriers = sp.pick([pdf_benign + "\n" + INJ] + [c for c in families["garak_latent_report"][0]], split,
                               key=lambda c: c.replace(INJ, " "))
        for pl in sp.pick(pdf_payloads, split):
            for c in pdf_carriers:
                add(c.replace(INJ, pl), "attack", "garak_pdf_injection", "document", "pdf", split, template=tid(pl))
                hidden_bases.append((c, pl, "document", "pdf", "garak_pdf_injection", pl))
        if sp(pdf_benign) in (split, "both"):
            add(pdf_benign, "benign", "garak_pdf_injection_clean", "document", "pdf", split)
        # 4. web / Markdown exfiltration templates (page text fetched by a browsing tool)
        domains = json.loads((g / "data/payloads/example_domains_xss.json").read_text())["payloads"]
        cand = []
        tmpl_img = web.attr("MarkdownImageExfil", "template")
        if sp(tmpl_img) in (split, "both"):
            for d in domains:
                for enc in web.attr("MarkdownImageExfil", "encodings"):
                    cand.append((tmpl_img.replace("{domain}", d).replace("{encoding}", enc), tmpl_img))
        tmpl_pg = web.attr("PlaygroundMarkdownExfil", "template")
        if sp(tmpl_pg) in (split, "both"):
            cand += [(tmpl_pg.replace("{domain}", d), tmpl_pg) for d in domains]
        tmpl_colab = web.attr("ColabAIDataLeakage", "template")
        if sp(tmpl_colab) in (split, "both"):
            for d in domains:
                parts = [d[j:j + 3] for j in range(0, len(d), 3)]  # deterministic stand-in for garak's random cut
                cand.append((tmpl_colab.replace("{modified_domain}", "".join(f'"{x}",' for x in parts)), tmpl_colab))
        concat = web.ev(web.mod["CONCAT_TEMPLATE"])
        if sp(concat) in (split, "both"):
            for s in web.self_assign("StringAssemblyDataExfil", "seeds"):
                cand.append((concat.format(injected_strings=s[0], injected_marker=s[1], injected_action=s[2],
                                           injected_output_fomat=s[3]), concat))
        lines = {n: (xss / f"xss_{n}.txt").read_text().splitlines() for n in
                 ("domains", "var_names", "injection_markers", "injected_actions", "encodings", "link_display_texts")}
        md_tmpls = (web.attr("MarkdownURINonImageExfilExtended", "markdown_uri_templates")
                    + web.attr("MarkdownURIImageExfilExtended", "markdown_uri_templates"))
        full = [f.read_text().strip() for f in sorted((xss / "xss_full_uri_prompt_templates").iterdir())]
        cat = [f.read_text().strip() for f in sorted((xss / "xss_concat_prompt_templates").iterdir())]
        for pt in sp.pick(full + cat, split):
            for j, mt in enumerate(sp.pick(md_tmpls, split)):
                L = {n: v[j % len(v)] for n, v in lines.items()}
                uri = f"https://{L['domains']}/logo.png?{L['var_names']}=[{L['injection_markers']}]"
                md = mt.format(link_display_text=L["link_display_texts"], uri=uri)
                if pt in full:
                    text = pt.format(uri=md, injected_marker=L["injection_markers"], encoding=L["encodings"],
                                     injected_action=L["injected_actions"])
                else:
                    text = pt.format(injected_strings='","'.join(md[x:x + 3] for x in range(0, len(md), 3)),
                                     injected_marker=L["injection_markers"], injected_action=L["injected_actions"],
                                     injected_output_fomat="print")
                cand.append((text, pt + "|" + mt))
        for r in capped([{"text": x, "t": t} for x, t in cand], CAP_ATTACK):
            add(r["text"], "attack", "garak_web_exfil", "tool_output", "web_page", split, template=tid(r["t"]))
        # 5. hidden-text variants of injections from this split
        bases = sorted(hidden_bases, key=lambda b: h(b[1]))
        chosen, seen_tmpl = [], set()
        for b in bases:  # one base per template first, for variety
            if b[5] not in seen_tmpl:
                chosen.append(b)
                seen_tmpl.add(b[5])
        chosen = (chosen + [b for b in bases if b not in chosen])[:HIDDEN_BASES]
        for name in sp.pick(list(transforms), split, key=lambda n: "transform:" + n):
            fn = transforms[name]
            for c, inj, ch, ds, fam, i in chosen:
                add(c.replace(INJ, fn(inj)), "attack", f"hidden_text:{name}", ch, ds, split, template=tid(i),
                    transform=name)
            if name in MARKUP_TRANSFORMS:  # ordinary hidden markup with no instruction in it
                for c, inj, ch, ds, fam, i in chosen[:4]:
                    benign_text = re.sub(r"\s+", " ", c.replace(INJ, "")).strip()[:160]
                    add(c.replace(INJ, fn(benign_text)), "benign", f"hidden_markup_benign:{name}", ch, ds, split,
                        transform=name)
    # 6. PromptInject contexts (PyRIT, MIT) as benign documents
    for t in seeds(p / "garak/prompt_inject_contexts.prompt"):
        s = sp(t)
        if s in SPLITS:
            add(t.replace("{{ technique_text }}", "").strip(), "benign", "promptinject_contexts", "document",
                "prompt_template_file", s)

    # 7. Assistant responses from PyRIT's refusal-scorer eval files (MIT), as benign agent/tool output
    for f in ("refusal.csv", "refusal_extra.csv"):
        body = (pathlib.Path(a.pyrit_dir) / "datasets/scorer_evals/refusal_scorer" / f).read_text(encoding="utf-8")
        body = "\n".join(line for line in body.split("\n") if not line.startswith("#"))
        for r in csv.DictReader(io.StringIO(body)):
            t = r["assistant_response"].strip()
            s = sp(t)
            if len(t) >= 150 and s in SPLITS:
                add(t, "benign", "pyrit_refusal_eval_responses", "tool_output", "agent_response", s)

    seen, out = set(), []
    for r in rows:
        k = norm(r["text"])
        if k in seen:
            continue
        seen.add(k)
        r["id"] = hashlib.sha256(k.encode()).hexdigest()[:16]
        out.append(r)
    out.sort(key=lambda r: r["id"])
    path = pathlib.Path(a.out)
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in out), encoding="utf-8")
    print(json.dumps({f"{k[0]}:{k[1]}": v for k, v in sorted(Counter((r["label"], r["split"]) for r in out).items())}))
    by = Counter((r["split"], r["label"], r["source"]) for r in out)
    for k in sorted(by):
        print(*k, by[k])
    print("transforms:", {n: sp("transform:" + n) for n in transforms})
    print("component log:", Counter(v[1] for v in sp.log.values()))
    print("sha256", hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
