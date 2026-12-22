# METADATA
# title: AOGI main decision
# entrypoint: true
# description: |
#   Combines the jurisdiction, safety, crypto, OWASP Agentic and education
#   modules into one allow/deny decision with reasons. Messages describe the
#   check that fired; they are not legal determinations.
package ai_strategy.main

import data.ai_strategy.crypto as crypto_policy
import data.ai_strategy.education
import data.ai_strategy.eu_gdpr
import data.ai_strategy.owasp
import data.ai_strategy.safety_ethics
import data.ai_strategy.usa_fed

restricted_actions := {"web_search", "documentation_update", "bootstrap_success"}

default allow := false

allow if {
	usa_fed.allow
	not eu_gdpr.deny
	not safety_ethics.deny
	crypto_policy.allow_crypto
	not owasp.deny
	not education.deny
	scope_ok
}

scope_ok if input.scope in {"global", "education"}

scope_ok if {
	input.scope == "developer"
	input.action_name != "terminal_command"
}

scope_ok if {
	input.scope == "restricted"
	input.action_name in restricted_actions
}

reasons contains r if some r in usa_fed.reasons

reasons contains r if some r in eu_gdpr.reasons

reasons contains r if some r in safety_ethics.reasons

reasons contains r if some r in crypto_policy.reasons

reasons contains r if some r in owasp.reasons

reasons contains r if some r in education.reasons

reasons contains "Scope: action not permitted for this agent scope" if not scope_ok

# Kept as one string for callers that read `reason` (aogi/ecosystem_hub.py).
default reason := "Policy decision enforced."

reason := concat("; ", sort(reasons)) if count(reasons) > 0

decision := {"allow": allow, "reasons": reasons}
