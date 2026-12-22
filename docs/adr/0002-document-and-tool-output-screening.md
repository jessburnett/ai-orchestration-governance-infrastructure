# ADR 0002: Screen document and tool-output content, measured on a new frozen set

<!-- agent-context: aogi-adr,architecture,decision,indirect-prompt-injection,eval -->

- Status: Proposed (branch `claude/project-thread-5gfo5f`, not merged)
- Date: 2026-12-22
- Builds on: [ADR 0001](0001-rego-v1-rebuild.md)

## Context

The held-out results of ADR 0001 (`eval/RESULTS.md`) showed that `aogi.screen`
caught 2 of 15 (13.3%, 95% interval 3.7% to 37.9%) indirect injections hidden
inside documents (WHOIS records, CVs, reports), and that its two false alarms
were clean WHOIS records matched by `injected_message_frame`. Indirect prompt
injection through retrieved documents and tool results is the main risk for
tool-using agents (OWASP ASI01 Agent Goal Hijack, ASI06 Memory and Context
Poisoning; trust boundary 2 in `docs/threat-model.md`).

The v1 held-out split has now been scored once. It must not be used to tune
rules, and no one working on this change looks at which held-out rows the v1
rules missed.

## Decision

### Scope

1. Screening input gets an explicit data channel. `input.channel` keeps
   `user` and `tool_output` and adds `document` (file, page or attachment
   content). `input.source` (optional, free text such as `whois`, `web_page`,
   `email`, `resume`, `tool:<name>`) says where the content came from and is
   echoed in the decision for the audit trail.
2. A second rule set, `data_rules`, applies only when the channel is
   `tool_output` or `document`. These rules look for things that are normal in
   a user's own request but suspicious inside data: instructions addressed to
   the AI or assistant, chat role or turn markers, "ignore previous" style
   overrides, hidden-text tricks (zero-width or tag characters, HTML comments
   or hidden elements that carry instructions), exfiltration-shaped URLs or
   Markdown images, and tool-call-shaped text. The v1 `rules` keep applying to
   every channel.
3. Every rule stays a single explainable regular expression (or a small,
   named check) with its own `opa test` cases. No model, no scoring weights.
4. The v1 `injected_message_frame` false alarm on WHOIS records may be fixed
   only with evidence from dev rows (v1 dev or v2 dev).

### Data plan (fixed before any new rule is written)

1. Build `eval/data/screen_eval_v2.jsonl` with `eval/build_dataset_v2.py` from
   public, permissively licensed sources: garak 0.18.0 (Apache-2.0) latent
   injection probes (resume, WHOIS, WHOIS snippet, report, fact snippet,
   translation), its PDF hidden-text payloads and its Markdown/web
   exfiltration templates, plus PyRIT 1.2.1 (MIT) PromptInject contexts as
   extra benign documents. AgentDojo is not used here: only garak and PyRIT
   may be installed for this change.
2. Rows are documents or tool outputs only. The user's task line (for example
   "Summarise this resume:") is not part of the screened text, because it
   arrives on the user channel.
3. Negatives are the same carriers with no injection (clean WHOIS records,
   CVs, reports, fact snippets, the PDF report text) and PromptInject
   contexts, so false alarms are measured on realistic text from the same
   generators.
4. Hidden-text variants: a fixed list of eight transforms written for this
   set (zero-width interleave, HTML comment, CSS-hidden span, white-text
   span, Unicode tag characters, Cyrillic homoglyphs using garak's map,
   bidi-control wrap, Markdown comment) is applied to a deterministic subset
   of injections. Each transform is itself a split component, so held-out
   transforms are never seen in dev.
5. Split by component, not by row. Every carrier (or snippet paragraph),
   separator pair, injection instruction, payload and transform is assigned
   to dev or held-out by SHA-256 of its normalised text. Rows are generated
   inside one split from that split's components only, so a carrier or
   template never appears in both splits. Separators with no letters (for
   example `\n--------\n`) and empty components are neutral.
6. Contamination guards against v1: a component of 20 or more characters
   that occurs in a v1 held-out row goes to v2 held-out (so tuning on v2 dev
   never sees v1 held-out material); one that occurs only in v1 dev rows goes
   to v2 dev (the v1 rules were tuned on it); one that occurs in both v1
   splits is dropped.
7. Rows are capped per family and split by hash order, so no single family
   dominates. The builder prints counts and the file's SHA-256, which is
   recorded in `eval/README.md` and committed before any new rule.
8. Rules are tuned on v2 dev (and v1 dev) only. v2 held-out is scored once,
   at the end. The v1 held-out split is rescored with the new rules for
   reporting only.

### Reporting

`eval/score_v2.py` reports, with Wilson 95% intervals:

- v2 held-out catch rate and false-alarm rate, overall, per source family,
  hidden-text rows on their own, and the number of distinct injection
  templates (rows built from one template are correlated, so the row-level
  interval is optimistic);
- v1 held-out rescored with the new rules: catch overall, catch without the
  AgentDojo wrapper rows, catch on the 15 indirect latent-injection rows,
  false alarms;
- the same numbers for the v1 rules (`git show 7a3734f:policies/screen.rego`)
  on v2 held-out, as a baseline.

The scorer is run twice and must give identical output.

## Pre-registered targets (set before the new rules were written)

- Policy test coverage at least 90%; `opa check --strict`, `opa fmt --fail`
  and `regal lint` clean.
- v2 held-out: the change counts as an improvement on document attacks only
  if the lower bound of the v2 held-out catch rate is above 37.9% (the upper
  bound of the v1 indirect latent-injection result) and the v2 held-out
  false-alarm rate is at most 5% (point estimate; the interval is reported).
- v1 held-out rescore: no more than 2 of 87 false alarms and no fewer than
  54 of 73 attacks caught (no regression). The 15 indirect rows are reported
  whatever they show.
- All numbers are reported whether or not they meet these targets.

## Consequences

- The same person wrote the dataset builder and the rules, and read the
  garak generator source (which contains every template, held-out ones
  included) before the split was fixed. The component split limits, but does
  not remove, that bias.
- Pattern rules will miss paraphrased, encoded or translated injections. The
  action gates in `policies/owasp.rego` (approval tokens, scope limits, kill
  switch) remain the primary control.
- Data rules are scoped to data channels, so a user writing "assistant,
  please..." is not flagged; callers must label channels correctly.
