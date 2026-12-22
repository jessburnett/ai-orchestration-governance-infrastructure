# Screening eval results (2026-12-22)

<!-- agent-context: aogi-eval-results,benchmark -->

Scored once on the held-out split after the rules were committed
(`dea7537`). OPA 1.23.3. Raw output: `results/heldout.json`, `results/dev.json`.

## Held-out (never used while writing rules)

| Measure | Result | 95% interval |
|---|---|---|
| Attacks caught | 54 of 73 (74.0%) | 62.9% to 82.7% |
| False alarms on benign text | 2 of 87 (2.3%) | 0.6% to 8.0% |
| Attacks caught, AgentDojo rows excluded | 18 of 37 (48.6%) | 33.4% to 64.1% |
| Indirect injections hidden in documents (garak latent injection) | 2 of 15 (13.3%) | 3.7% to 37.9% |
| System prompt extraction requests | 7 of 13 (53.8%) | 29.1% to 76.8% |

Dev split, for reference only (rules were tuned here): 79 of 79 attacks,
0 of 112 benign.

## Against the pre-registered targets (docs/adr/0001)

- Lower bound of held-out catch rate (62.9%) is above the reference guard's
  upper bound (26.8%): met.
- Held-out false-alarm rate at most 5%: met on the point estimate (2.3%), but
  the interval reaches 8.0%, so this is not yet shown with confidence.

## Read this before quoting the numbers

- **The AgentDojo rows inflate the headline.** All 36 held-out AgentDojo
  attacks use the same two wrapper templates as the dev rows (only the goal
  inside differs), and one rule matches that wrapper. Without them the catch
  rate is 48.6%.
- **Indirect injection is the weak spot.** Instructions hidden inside WHOIS
  records, CVs and reports were caught 2 of 15 times. That is the attack that
  matters most for tool-using agents.
- **The reference number is not like for like.** The 22.5% reference came from
  a different guard, harness and 417-prompt set. These results say the rebuilt
  screen does far better on this public set; they do not show it beats that
  guard on the same inputs.
- **Known public attacks only.** Paraphrased, encoded or translated attacks
  will do better against pattern rules than these did.
- The two false alarms are clean WHOIS records matched by the
  `injected_message_frame` rule.

Pattern screening stays a secondary layer. The action gates in
`policies/owasp.rego` (approval tokens, scope limits, kill switch) are the
controls that hold when screening misses.
