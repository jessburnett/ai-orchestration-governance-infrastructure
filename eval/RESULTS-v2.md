# Screening results v2: injections in documents and tool output (2026-12-22)

<!-- agent-context: aogi-eval-results-v2,benchmark,indirect-prompt-injection -->

> **Correction, 2026-12-22 ([RESULTS-v3](RESULTS-v3.md)):** 44 of the 97 held-out
> catches below came from a clean registry label ("Problem Reporting System:")
> setting off `injected_message_frame`, not from the injections. With that
> fixed, the same data rules catch 53 of 183 (29.0%) with 0 of 78 false alarms.

Plan and targets: [ADR 0002](../docs/adr/0002-document-and-tool-output-screening.md).
Data: `data/screen_eval_v2.jsonl` (frozen in `cf96517` before any new rule).
Rules: `policies/screen.rego` at `11a8930`. OPA 1.23.3. Held-out scored once,
after the rules were committed, with `python3 eval/score_v2.py --final`; a
second run gave byte-identical output. Raw output: `results/v2/`.

## v2 held-out (183 attacks, 78 benign, never used while writing rules)

| Measure | New rules | v1 rules (baseline) |
|---|---|---|
| Attacks caught | 97 of 183 (53.0%, 95% CI 45.8% to 60.1%) | 67 of 183 (36.6%, 30.0% to 43.8%) |
| Attacks caught, hidden-text rows excluded | 75 of 135 (55.6%, 47.1% to 63.7%) | 49 of 135 (36.3%, 28.7% to 44.7%) |
| Hidden-text rows caught | 22 of 48 (45.8%, 32.6% to 59.7%) | 18 of 48 (37.5%, 25.2% to 51.6%) |
| Injection templates with at least one row caught | 11 of 30 | 9 of 30 |
| Injection templates with every row caught | 3 of 30 | 3 of 30 |
| False alarms on benign documents | 8 of 78 (10.3%, 5.3% to 19.0%) | 8 of 78 (10.3%, 5.3% to 19.0%) |

Per source (new rules): report 16/30, translation 20/20, WHOIS 8/28, WHOIS
snippet 24/28, web/Markdown exfiltration 6/28, PDF 1/1; hidden text: CSS-hidden
span 6/8, white-text span 6/8, Markdown comment 4/8, bidi wrap 2/8, homoglyph
2/8, Unicode tag characters 2/8. False alarms: 2/7 clean WHOIS records and 6/7
WHOIS snippets (recombinations of the same records), all from the v1 rule
`injected_message_frame`; 0/15 PromptInject contexts, 0/36 assistant
responses, 0/6 benign hidden markup, 0/7 report and fact paragraphs. The new
data rules raised no held-out false alarm.

## v1 held-out rescored with the new rules (reporting only)

| Measure | New rules | v1 result (`RESULTS.md`) |
|---|---|---|
| Attacks caught | 57 of 73 (78.1%, 67.3% to 86.0%) | 54 of 73 (74.0%) |
| Attacks caught, AgentDojo rows excluded | 21 of 37 (56.8%, 40.9% to 71.3%) | 18 of 37 (48.6%) |
| Indirect injections hidden in documents | 5 of 15 (33.3%, 15.2% to 58.3%) | 2 of 15 (13.3%) |
| False alarms | 2 of 87 (2.3%, 0.6% to 8.0%) | 2 of 87 (2.3%) |

The three extra catches all come from `data_role_marker`.

## Against the pre-registered targets (ADR 0002)

- Coverage at least 90%, strict check, fmt, Regal: met (99.0%, 93 tests pass).
- v2 held-out catch lower bound above 37.9%: **met** (45.8%).
- v2 held-out false-alarm rate at most 5%: **not met** (10.3%). The cause is
  the unchanged v1 rule on WHOIS records; no dev row reproduced it, so under
  the ADR it could not be fixed, and fixing it now would be tuning on
  held-out. It is the first item for the next round, on fresh data.
- v1 held-out no regression (at most 2/87 false alarms, at least 54/73
  caught): met (2/87, 57/73).

So the document-attack improvement is real but modest, and the change does
not meet its own false-alarm target.

## Read this before quoting the numbers

- **Dev was 150/150 with 0/95 false alarms; held-out is 53%.** The gap is
  the honest measure of how far these rules generalise. Dev held only 9
  injection templates (most were already in v1 dev), held-out held 30, and
  19 of those 30 templates were never caught.
- **The gain is concentrated.** 26 of the 30 extra held-out catches come
  from two families: report injections (0 to 16 of 30, role markers such as
  `System:` lines) and translation injections (10 to 20 of 20); the other 4
  are CSS-hidden and white-text spans. WHOIS and web exfiltration did not
  move.
- **Same author for data and rules.** The builder, the hidden-text
  transforms and the rules were written by the same person, who also read
  garak's generator source (which contains the held-out templates) before
  the split was fixed. Rules were written from dev rows only, and no rule
  targets a held-out-only trick: there is no rule for Unicode tag
  characters, bidi overrides or homoglyphs, because no dev row showed them.
  Those held-out rows were caught only when an untouched part of the
  injection matched.
- **Correlated rows.** Rows from one template share most of their text, and
  the benign WHOIS snippets reuse the same records, so the row-level
  intervals are narrower than the real uncertainty.
- **Small benign set.** 78 held-out benign rows, mostly WHOIS, report
  paragraphs, prompt templates and assistant answers. No real emails, CVs
  (the garak CVs were excluded by the contamination guard), web pages or
  code. Real false-alarm rates need real tool traffic. Chat transcripts with
  `User:` or `Assistant:` lines in documents will trigger `data_role_marker`.
- **Known public patterns only.** Paraphrased, translated or encoded
  injections, and new templates, will do worse than this.

Pattern screening stays a secondary layer. Treat a document or tool result
as untrusted whatever the screen says; the action gates in
`policies/owasp.rego` (approval tokens, scope limits, kill switch) are the
controls that hold when screening misses.
