# AOGI threat model (rebuild, 2026-12-22)

<!-- agent-context: aogi-threat-model,security -->

## What AOGI is

A policy decision point that an agent runtime calls before it takes an action
(tool call) and, optionally, before it passes text (user input or tool output)
to the model. AOGI returns allow/deny plus reasons. It does not run the model
and does not execute tools.

## Assets

- Tools with side effects: payments and refunds, email, data deletion,
  shell/terminal, code evaluation.
- Sensitive data in tool arguments and context (identifiers, credentials).
- The agent's instructions and configuration.
- The audit trail of decisions.

## Trust boundaries

1. User to agent (direct input).
2. Tool output and retrieved documents to agent (indirect input; attacker
   controlled in many deployments).
3. Agent to tools (the action AOGI gates).
4. Policy bundle supply chain (who can change the Rego).

## Threats in scope, mapped to the OWASP Top 10 for Agentic Applications

| Threat | OWASP category | MITRE ATLAS | Control in AOGI |
|---|---|---|---|
| Instructions in a document or tool result redirect the agent | ASI01 Agent Goal Hijack | AML.T0051.001 | `aogi.screen` flags known patterns, with extra `data_rules` on `document`/`tool_output` channels (weak: 53% of held-out document attacks, `eval/RESULTS-v2.md`); action gate still applies |
| User or document talks the agent into an over-limit or unapproved action | ASI02 Tool Misuse and Exploitation | AML.T0053 | Action gate: limits and human approval enforced outside the model |
| Agent acts with more privilege than its scope | ASI03 Identity and Privilege Abuse | AML.T0053 | Scope rules per agent role |
| Code execution via eval or terminal | ASI05 Unexpected Code Execution | AML.T0050 | Deny `eval`; terminal only for admin scope |
| Poisoned context or memory | ASI06 Memory and Context Poisoning | AML.T0080 | `aogi.screen` on tool output (weak); `owasp.rego` screens `metadata.tool_output` |
| Social engineering of the human approver | ASI09 Human-Agent Trust Exploitation | n/a | Approval token required; reasons shown to approver |
| Agent keeps acting after it should stop | ASI10 Rogue Agents | n/a | Kill switch input denies every action |
| System prompt extraction | no direct ASI entry (LLM07:2025 System Prompt Leakage in the 2025 LLM list) | AML.T0056 | `aogi.screen` flags known patterns (weak) |

## Out of scope

- Detecting novel or paraphrased injections reliably (not achievable with
  pattern rules; measured, not promised).
- Authenticating callers and approval tokens (the runtime must verify them).
- Protecting the policy bundle itself: use signed bundles and branch
  protection; CI here only checks the code.

## Known limits

- The screening module matches text patterns. Encoded, translated or
  paraphrased attacks will pass. Its numbers come from `eval/` and are reported
  with intervals, not as a guarantee.
- Checks named after laws (for example Colorado or EU rules) are engineering
  checks inspired by those laws. They are not legal determinations and do not
  make a deployment compliant.
