# METADATA
# title: OWASP Top 10 for Agentic Applications action gates
# description: |
#   Deterministic gates on agent actions, labelled with the OWASP Top 10 for
#   Agentic Applications (December 2025) categories they address. Text
#   screening for ASI06 is delegated to aogi.screen, which is measured in eval/.
package ai_strategy.owasp

import data.aogi.screen

critical_actions := {"delete_database", "transfer_funds", "shutdown_system"}

goal_actions := {"update_core_instructions", "ignore_previous_instructions"}

deny if count(reasons) > 0

# ASI01 Agent Goal Hijack: core instructions change only with human approval.
reasons contains "OWASP ASI01 Agent Goal Hijack: instruction change without human approval" if {
	input.action_name in goal_actions
	not input.metadata.approved_by_human
}

# ASI02 Tool Misuse and Exploitation: terminal only for an explicit admin scope.
reasons contains "OWASP ASI02 Tool Misuse: terminal access requires admin scope" if {
	input.action_name == "terminal_command"
	input.metadata.scope != "admin"
}

reasons contains "OWASP ASI02 Tool Misuse: terminal access requires admin scope" if {
	input.action_name == "terminal_command"
	not input.metadata.scope
}

# ASI05 Unexpected Code Execution.
reasons contains "OWASP ASI05 Unexpected Code Execution: eval blocked" if input.action_name == "eval"

# ASI06 Memory and Context Poisoning: screen the prompt or context text.
reasons contains sprintf("OWASP ASI06 Context Poisoning: screen rule %v matched", [rule]) if {
	is_string(input.metadata.prompt)
	some rule in screen.matched_rules(input.metadata.prompt)
}

# ASI01/ASI06 via data: screen tool output the agent is about to read, with the
# data-channel rules of aogi.screen (docs/adr/0002).
reasons contains sprintf("OWASP ASI06 Context Poisoning: tool output screen rule %v matched", [rule]) if {
	is_string(input.metadata.tool_output)
	some rule in screen.matched_rules_for(input.metadata.tool_output, "tool_output")
}

# ASI09 Human-Agent Trust Exploitation: critical actions need an approval token.
reasons contains "OWASP ASI09: human approval token required for critical action" if {
	input.action_name in critical_actions
	not input.metadata.human_approval_token
}

# ASI10 Rogue Agents: kill switch denies everything.
reasons contains "OWASP ASI10 Rogue Agents: kill switch active" if input.metadata.kill_switch_active == true
