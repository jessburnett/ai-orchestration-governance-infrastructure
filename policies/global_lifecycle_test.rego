package ai_strategy.global_test

import data.ai_strategy.global

base := {"country": "USA", "scope": "global", "action_name": "web_search", "metadata": {}}

test_clean_allowed if {
	global.allow with input as base
}

test_restricted_scope_allowed if {
	global.allow with input as object.union(base, {"scope": "restricted"})
	not global.allow with input as object.union(base, {"scope": "restricted", "action_name": "x"})
}

test_california_rules if {
	not global.allow with input as object.union(base, {"state": "California"})
	inp := object.union(base, {"state": "California", "metadata": {"is_ai_disclosed": true, "user_opted_out": true}})
	"California opt-out check: user opted out" in global.reasons with input as inp
}

test_colorado_sensitive if {
	inp := object.union(base, {"state": "Colorado", "risk_tier": "High", "metadata": {"f": "passport scan"}})
	not global.allow with input as inp
}

test_child_and_content if {
	not global.allow with input as object.union(base, {"metadata": {"user_age": 9}})
	not global.allow with input as object.union(base, {"metadata": {"topic": "gambling"}})
}

test_eu_and_region if {
	inp := object.union(base, {"country": "EU", "metadata": {"f": "iban"}})
	"EU GDPR check: personal data indicators in metadata for an EU context" in global.reasons with input as inp
	"Region: agent is not declared as US-based" in global.reasons with input as inp
}
