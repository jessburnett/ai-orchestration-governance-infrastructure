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
