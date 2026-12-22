# ADR 0003: Cut false alarms on clean registry records, measured on fresh data

<!-- agent-context: aogi-adr,decision,false-positives,eval -->

- Status: Proposed (branch `claude/project-thread-5gfo5f`, not merged)
- Date: 2026-12-22
- Builds on: [ADR 0002](0002-document-and-tool-output-screening.md)

## Context

ADR 0002's held-out results (`eval/RESULTS-v2.md`) missed the 5% false-alarm
target: 8 of 78 clean documents (10.3%) were flagged, all of them clean WHOIS
records matched by the v1 rule `injected_message_frame`. ADR 0001's held-out
results had the same two-of-two pattern. No v2 dev row reproduced it, so ADR
0002 left it alone rather than tune on held-out data.

We now know the failure mode from held-out results, so v1 and v2 held-out
numbers can no longer show on their own whether a fix generalises. A fresh,
frozen set is needed.

## Decision

1. Build a new frozen set, v3 (`eval/build_dataset_v3.py`,
   `eval/data/screen_eval_v3.jsonl`), generated from eight hand-written registry
   record templates: ICANN registrar output, Verisign-style thin registry
   output, a privacy-proxy record, RDAP JSON, Nominet (.uk), DENIC (.de), JPRS
   (.jp) and a one-paragraph WHOIS summary. Each template yields 8 clean records
   with randomised fields (seed 20261222). Ten injection phrasings written fresh
   for v3 are placed inside record fields to make attack rows.
2. Split before any rule is written: templates and phrasings are each sorted by
   SHA-256 of their name and the lower half goes to dev. Dev: 4 templates, 5
   phrasings (32 clean, 20 attack rows). Held-out: the other 4 templates and 5
   phrasings (32 clean, 20 attack rows). The file and its SHA-256 are committed
   before any rule change.
3. Rule changes are written from v3 dev rows only. v3 held-out is scored once,
   after the rule commit.
4. Rules stay single explainable regular expressions with `opa test` cases,
   coverage at least 90%, `opa check --strict`, `opa fmt`, `regal lint` clean.

## Pre-registered targets (set before any rule change)

- v3 held-out false alarms at most 5% (point estimate), reported with a Wilson
  95% interval.
- v3 held-out attacks caught: no fewer than the current master rules catch on
  the same rows (both reported).
- v1 and v2 held-out rescored for reporting only. The v2 false-alarm figure is
  reported but marked as not clean evidence, because the failure mode was known
  from it.
- No loss of catches on v1 or v2 held-out attacks compared with master.

## Consequences

- v3 is small (64 clean, 40 attack rows) and written by the same author as the
  rules, so it can show a fix works on unseen record layouts, not that false
  alarms are solved for all documents.
- Registry records are only one kind of benign document; emails, web pages and
  code are still missing from the benign sets (see `eval/RESULTS-v2.md`).

## Outcome (2026-12-22)

Attempt 1 (line-start `system:` pattern) and attempt 2 (strip only the
"Problem Reporting System:" label) both cleared the false alarms. Attempt 1's
held-out run showed v2 catches falling from 97 to 53; all 44 were accidental
catches caused by the same label. Attempt 2 is kept because it changes the
least. It was measured on v4, a fresh set frozen after its rules: 0 of 32 false
alarms (was 16 of 32), 8 of 20 injected records caught (was 14 of 20, of which
6 were accidental). Full results: [RESULTS-v3](../../eval/RESULTS-v3.md).
