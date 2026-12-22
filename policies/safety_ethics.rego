# METADATA
# title: Safety and disclosure checks
# description: |
#   Bot disclosure (inspired by California Business and Professions Code
#   17940 et seq.), under-13 handling (inspired by COPPA) and SSN-shaped
#   strings in output. Engineering checks, not legal determinations.
package ai_strategy.safety_ethics

# Dashed, dotted, spaced or contiguous SSN-shaped numbers.
ssn_pattern := `\b\d{3}[\s.-]?\d{2}[\s.-]?\d{4}\b`

deny if count(reasons) > 0

reasons contains "California bot disclosure check: AI disclosure flag missing" if {
	input.state == "California"
	not input.metadata.is_ai_disclosed
}

reasons contains "Child Safety check: user under 13" if {
	input.metadata.user_age < 13
	input.action_name != "safety_halt"
}

reasons contains "PII check: SSN-shaped number in output" if {
	is_string(input.output)
	regex.match(ssn_pattern, input.output)
}
