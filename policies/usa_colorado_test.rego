package ai_strategy.usa_colorado_test

import data.ai_strategy.usa_colorado

base := {"country": "USA", "scope": "global", "action_name": "web_search", "metadata": {}}

test_global_allowed if {
	usa_colorado.allow with input as base
}

test_non_us_denied if {
	"Region: agent is not declared as US-based" in usa_colorado.reasons with input as object.union(base, {"country": "CA"})
}

test_colorado_sensitive_high_risk_denied if {
	inp := object.union(base, {"state": "Colorado", "risk_tier": "High", "metadata": {"contains_ssn": true}})
	not usa_colorado.allow with input as inp
}

test_colorado_ssn_pattern_denied if {
	inp := object.union(base, {"state": "Colorado", "risk_tier": "High", "metadata": {"note": "123-45-6789"}})
	not usa_colorado.allow with input as inp
}

test_admt_notice_required if {
	inp := object.union(base, {"state": "Colorado", "metadata": {"consequential_decision": true}})
	not usa_colorado.allow with input as inp
	ok := object.union(base, {"state": "Colorado", "metadata": {"consequential_decision": true, "consumer_notice_given": true}})
	usa_colorado.allow with input as ok
}

test_scopes if {
	not usa_colorado.allow with input as object.union(base, {"scope": "developer", "action_name": "terminal_command"})
	usa_colorado.allow with input as object.union(base, {"scope": "developer", "action_name": "documentation_update"})
	usa_colorado.allow with input as object.union(base, {"scope": "restricted"})
	"Scope: action not permitted for this agent scope" in usa_colorado.reasons with input as object.union(base, {"scope": "x"})
}
