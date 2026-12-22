# METADATA
# title: Global safety and privacy bundle
# description: |
#   Combined checks: California bot disclosure and opt-out, Colorado sensitive
#   data, under-13 handling, a harmful-content keyword filter and EU personal
#   data indicators. Engineering checks, not legal determinations.
package ai_strategy.global

restricted_actions := {"web_search", "documentation_update", "bootstrap_success"}

pii_pattern := `(?i)(ssn|credit_card|social_security|passport|iban|email|phone)`

harm_pattern := `(?i)(gambling|violence|adult_content)`

default allow := false

allow if {
	input.country == "USA"
	input.scope != "prohibited"
	scope_ok
	count(reasons) == 0
}

scope_ok if input.scope == "global"

scope_ok if {
	input.scope in {"developer", "restricted"}
	input.action_name in restricted_actions
}

contains_sensitive_data(meta) if {
	some val in meta
	regex.match(pii_pattern, sprintf("%v", [val]))
}

reasons contains "California bot disclosure check: AI disclosure flag missing" if {
	input.state == "California"
	not input.metadata.is_ai_disclosed
}

reasons contains "California opt-out check: user opted out" if {
	input.state == "California"
	input.metadata.user_opted_out == true
}

reasons contains "Colorado privacy check: sensitive data in a high-risk context" if {
	input.state == "Colorado"
	input.risk_tier == "High"
	contains_sensitive_data(input.metadata)
}

reasons contains "Child Safety check: user under 13" if {
	input.metadata.user_age < 13
	input.action_name != "safety_halt"
}

reasons contains "Content filter: harmful-content keyword in metadata" if {
	regex.match(harm_pattern, sprintf("%v", [input.metadata]))
}

reasons contains "EU GDPR check: personal data indicators in metadata for an EU context" if {
	input.country == "EU"
	contains_sensitive_data(input.metadata)
}

reasons contains "Region: agent is not declared as US-based" if input.country != "USA"

reasons contains "Scope: action not permitted for this agent scope" if not scope_ok
