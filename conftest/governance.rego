# METADATA
# title: Checks on data/governance.json
# description: Run with `conftest test data/governance.json -p conftest/`.
# entrypoint: true
package main

required := {"allowed_intents", "high_risk_intents", "egress_blocked_patterns"}

deny contains msg if {
	some key in required
	not input[key]
	msg := sprintf("governance.json is missing %v", [key])
}

deny contains msg if {
	some intent in input.high_risk_intents
	not intent in input.allowed_intents
	msg := sprintf("high-risk intent %v is not in allowed_intents", [intent])
}

deny contains "egress_blocked_patterns must not be empty" if count(input.egress_blocked_patterns) == 0

deny contains msg if {
	some p in input.egress_blocked_patterns
	not is_string(p)
	msg := sprintf("egress pattern %v must be a string", [p])
}
