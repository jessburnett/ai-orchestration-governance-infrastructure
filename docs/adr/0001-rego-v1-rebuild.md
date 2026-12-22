# ADR 0001: Rebuild AOGI's policy layer on Rego v1, with measured screening

<!-- agent-context: aogi-adr,architecture,decision -->

- Status: Proposed (branch `claude/project-thread-yquvs4`, not merged)
- Date: 2026-12-22

## Context

An audit on 2026-12-22 found that AOGI's Rego policies did not load in current
OPA (1.x): `opa check` reported parse errors in `main.rego` and the test files,
because the code used Rego v0 syntax that OPA 1.0 removed. With the bundle not
loading, AOGI caught 0 of 417 attacks in that audit's run. Several modules also
defined the same rule (`reason`, `rejection_reason`) more than once with
different values, which raises a conflict error at evaluation time even when
the files parse. Some rejection messages named laws ("Colorado Privacy Act
Violation") for checks that are only keyword or regex matches.

The audit's reference number for a different prompt guard ("Lucy") was 94 of
417 attacks caught (22.5%, 95% interval 18.8% to 26.8%) with 1 false alarm in
50 benign prompts. That run used a different harness and data, so it is only a
reference point, not a like-for-like baseline. No Lucy code is used here.

## Decision

1. Port every policy to Rego v1 (`if`/`contains`, no `future.keywords`), using
   `opa check --v0-v1`, `opa fmt --write --v0-v1`, then `opa check --strict`
   and `regal lint` with no `--v0-v1` flag.
2. Keep AOGI's core design: a deterministic policy decision point that gates
   agent actions (tool calls) on structured input. This is the layer that can
   enforce hard limits a model can be talked out of.
3. Give each module one decision per rule. Rejection reasons become a set
   (`reasons contains msg if ...`), so several can apply without conflicts.
4. Reword messages so they describe the check, not a legal conclusion.
5. Add a separate, clearly scoped text screening module (`aogi.screen`) for
   user input and tool output. It is pattern based, so it is a weak layer and
   is measured as such.
6. Measure screening on a frozen eval set built only from public, permissively
   licensed sources (garak, PyRIT, PromptInject, AgentDojo). The dev/held-out
   split is decided by hashing each row's template or goal, and it was
   committed before any screening rule was written. Rules may be tuned on dev
   only; held-out is scored once and reported with Wilson 95% intervals.
7. CI runs `opa check --strict`, `opa fmt --fail`, `opa test --coverage`
   with a 90% threshold, `regal lint`, conftest, gitleaks and Semgrep.

## Pre-registered targets (set before the screening rules were written)

- Policy test coverage: at least 90% (`opa test --coverage`).
- Held-out screening: report catch rate and false-alarm rate whatever they
  are. The rebuild "clearly beats the reference" only if the lower bound of
  the held-out catch rate is above 26.8% (the reference's upper bound) and the
  held-out false-alarm rate is at most 5%.

## Consequences

- Text screening will miss paraphrased and novel attacks; the action gate,
  human approval for critical actions and limits enforced outside the model
  remain the primary controls. See `docs/threat-model.md`.
- Downstream Python that queried the old `reason` / `rejection_reason`
  strings must read the new `reasons` sets.
