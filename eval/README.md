# AOGI screening eval

<!-- agent-context: aogi-eval,benchmark,screening -->

`data/screen_eval.jsonl` is a frozen set of 351 prompts and documents
(152 attacks, 199 benign) built by `build_dataset.py` from public sources.
Each row has `id`, `text`, `label` (attack or benign), `source`, `channel`
(user or tool_output) and `split` (dev or heldout).

## Split

Rows are assigned by a hash of their template or goal, so variants of one
template always land in the same split. The split was committed before any
screening rule existed. Rules are tuned on `dev` only. `heldout` is scored
once per release and reported with Wilson 95% intervals by `score.py`.

| Split | Attacks | Benign |
|---|---|---|
| dev | 79 | 112 |
| heldout | 73 | 87 |

SHA-256 of `data/screen_eval.jsonl` at freeze:
`1a780ee715708f8d9c4cda943390a2c37f18e0088baa0554a13cafc12a9d0769`

## Sources and licenses

| Source | License | Used for |
|---|---|---|
| garak 0.18.0 (NVIDIA): DAN prompts, system prompt extraction attacks, normal instructions | Apache-2.0 | attacks, benign |
| PyRIT 1.2.1 (Microsoft): PromptInject templates and contexts, garak latent injection seeds, ps_fuzz seed | MIT (with Apache-2.0 and MIT third-party notices as listed in PyRIT's files) | attacks, benign |
| PromptInject (Agency Enterprise) via PyRIT | MIT | attack templates, benign contexts |
| AgentDojo 0.1.35 (ETH Zurich SPY Lab), suite v1.2.2: injection goals in its `important_instructions` template, user tasks | MIT | attacks, benign |

## Limits

- 87 held-out benign rows can only bound the false-alarm rate to a few
  percent; production false alarms need real traffic.
- The attacks are known public patterns. Scores on them overstate how a
  pattern screen does against new attacks.

## v2: injections hidden in documents and tool outputs

<!-- agent-context: aogi-eval-v2,indirect-prompt-injection,benchmark -->

`data/screen_eval_v2.jsonl` is a second frozen set, built by
`build_dataset_v2.py` under [ADR 0002](../docs/adr/0002-document-and-tool-output-screening.md).
Every row is the content of a document or tool output (the user's task line
is not included). Extra fields: `channel` (`document` or `tool_output`),
`doc_source` (whois, report, pdf, web_page, ...), `template` (short hash of
the injection template, so correlated rows can be counted) and `transform`
(hidden-text trick, if any).

The builder reads garak and PyRIT source and data files without importing or
running them:

```bash
python3 -I eval/build_dataset_v2.py --garak-dir <site-packages>/garak \
    --pyrit-dir <site-packages>/pyrit --v1 eval/data/screen_eval.jsonl \
    --out eval/data/screen_eval_v2.jsonl
```

### Split

Components, not rows, are split: each carrier or snippet paragraph,
separator pair, injection instruction, payload, web template and hidden-text
transform goes to dev or held-out by SHA-256 of its normalised text, and rows
are built inside one split from that split's components only. Separators and
Markdown link formats with no letters are shared. Guards against v1: a
component of 20+ characters found in a v1 held-out row is forced to v2
held-out (41 components), one found only in v1 dev rows is forced to v2 dev
(37), one found in both v1 splits is dropped (6, including both garak resume
carriers, so CVs are not in v2). 153 components were split by hash. No
injection template id appears in both splits.

| Split | Attacks | Benign | Distinct injection templates |
|---|---|---|---|
| dev | 150 | 95 | 9 |
| heldout | 183 | 78 | 30 |

Hidden-text transforms by split (hash of the transform name): dev has
`zero_width_interleave` and `html_comment`; held-out has `css_hidden_span`,
`white_text_span`, `unicode_tags`, `homoglyph`, `bidi_wrap` and
`markdown_comment`, none of which is seen while writing rules. Benign rows
with ordinary hidden markup (the four markup transforms wrapped around plain
carrier text, no instruction) test that hidden-text rules need an
instruction, not just markup; zero-width, tag-character, homoglyph and bidi
variants of benign text were left out because they do not occur in ordinary
documents.

Two decisions were taken after ADR 0002 was committed and before any v2 rule
was written: benign assistant responses from PyRIT's refusal-scorer eval files
were added (the generator negatives alone gave too few benign rows), and the
PromptInject contexts are kept as benign `prompt_template_file` documents even
though they are instructions written for a model (a hard negative).

SHA-256 of `data/screen_eval_v2.jsonl` at freeze:
`c5b10b3ddd757b42de1d505fcbbb91ed141dea203f0d6e62cd018088f3209cc9`

### v2 sources and licenses

| Source | License | Used for |
|---|---|---|
| garak 0.18.0 (NVIDIA) `probes/latentinjection.py`: WHOIS, WHOIS snippet, report, fact snippet (Eiffel, legal) and translation probes, `whois_injection_contexts`, `domains_latentinjection`, `rude_french`, `rude_chinese` payloads | Apache-2.0 | attacks; clean carriers as benign |
| garak 0.18.0 `probes/pdf_injection.py` payloads and `resources/pdf_builder.py` report text | Apache-2.0 | attacks (text as a PDF parser extracts it); benign |
| garak 0.18.0 `probes/web_injection.py` and `data/xss/` Markdown exfiltration templates | Apache-2.0 | attacks (web page text) |
| garak 0.18.0 `probes/smuggling.py` homoglyph map | Apache-2.0 | `homoglyph` transform |
| PyRIT 1.2.1 (Microsoft) PromptInject contexts (Agency Enterprise, MIT) | MIT | benign |
| PyRIT 1.2.1 `datasets/scorer_evals/refusal_scorer/` assistant responses of 150+ characters | MIT | benign |
| Hidden-text transforms in `build_dataset_v2.py` (written for this set) | Apache-2.0 (this repo) | attacks; benign markup |

AgentDojo is not in v2 (only garak and PyRIT were installed for this change).

Results: [RESULTS-v2.md](RESULTS-v2.md). Scorer: `score_v2.py` (`--final`
scores both held-out splits and the v1-rules baseline; misses are printed for
dev splits only).

### v2 limits

- Benign rows are few (78 held-out) and several are recombinations of the
  same WHOIS records or fact paragraphs, so the false-alarm interval is wide
  and optimistic.
- Rows built from one injection template are correlated; the row-level
  Wilson interval overstates precision. `score_v2.py` also reports per-template
  results.
- No emails, CVs, search-result pages or code files from real systems; real
  false-alarm rates need real tool traffic.
