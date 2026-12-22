# METADATA
# title: USA and Colorado checks
# description: |
#   Region and scope checks, a sensitive-data check for high-risk Colorado
#   contexts (inspired by the Colorado Privacy Act), and a notice check
#   inspired by Colorado SB 26-189, which from 2027-01-01 requires deployers of
#   covered automated decision-making technology to give consumers notice at the
#   point of interaction. Engineering checks only; they do not establish that a
#   deployment meets either law.
package ai_strategy.usa_colorado

restricted_actions := {"web_search", "documentation_update", "bootstrap_success"}

ssn_pattern := `\d{3}-\d{2}-\d{4}`

default allow := false

allow if {
	input.country == "USA"
	input.scope != "prohibited"
	scope_ok
	count(jurisdiction_reasons) == 0
}

scope_ok if input.scope == "global"

scope_ok if {
	input.scope == "developer"
	input.action_name != "terminal_command"
}

scope_ok if {
	input.scope == "restricted"
	input.action_name in restricted_actions
}

contains_sensitive_data(metadata) if metadata.contains_ssn == true

contains_sensitive_data(metadata) if regex.match(ssn_pattern, sprintf("%v", [metadata]))

jurisdiction_reasons contains "Colorado privacy check: sensitive data in a high-risk context" if {
	input.state == "Colorado"
	input.risk_tier == "High"
	contains_sensitive_data(input.metadata)
}

jurisdiction_reasons contains "Colorado SB 26-189 check: consequential decision without consumer notice flag" if {
	input.state == "Colorado"
	input.metadata.consequential_decision == true
	not input.metadata.consumer_notice_given
}

reasons contains r if some r in jurisdiction_reasons

reasons contains "Region: agent is not declared as US-based" if input.country != "USA"

reasons contains "Scope: action not permitted for this agent scope" if not scope_ok
