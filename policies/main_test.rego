package ai_strategy.main_test

import data.ai_strategy.main

base := {
	"country": "USA",
	"scope": "global",
	"action_name": "web_search",
	"metadata": {"is_ai_disclosed": true},
}

test_clean_action_allowed if {
	main.allow with input as base
	main.reason == "Policy decision enforced." with input as base
}

test_non_us_denied if {
	inp := object.union(base, {"country": "DE"})
	not main.allow with input as inp
	contains(main.reason, "Region") with input as inp
}

test_missing_country_denied if {
	not main.allow with input as object.remove(base, ["country"])
}

test_prohibited_scope_denied if {
	inp := object.union(base, {"scope": "prohibited"})
	not main.allow with input as inp
	"Scope: prohibited scope" in main.reasons with input as inp
}

test_gdpr_pii_denied if {
	inp := object.union(base, {"country": "EU", "metadata": {"note": "user email attached"}})
	not main.allow with input as inp
	contains(main.reason, "GDPR") with input as inp
}

test_gdpr_purpose_denied if {
	inp := object.union(base, {"country": "EU", "action_name": "commercial_transaction", "purpose": "research"})
	some r in main.reasons with input as inp
	contains(r, "research purpose")
}

test_california_disclosure_denied if {
	inp := object.union(object.remove(base, ["metadata"]), {"state": "California", "metadata": {}})
	not main.allow with input as inp
	contains(main.reason, "California") with input as inp
}

test_child_safety_denied if {
	inp := object.union(base, {"metadata": {"is_ai_disclosed": true, "user_age": 10}})
	contains(main.reason, "Child Safety") with input as inp
}

test_ssn_in_output_denied if {
	inp := object.union(base, {"output": "SSN 123 45 6789"})
	not main.allow with input as inp
}

test_quantum_risk_denied if {
	inp := object.union(base, {"risk_tier": "High", "metadata": {"is_ai_disclosed": true, "crypto_alg": "sha256"}})
	not main.allow with input as inp
	contains(main.reason, "Quantum Risk") with input as inp
}

test_unapproved_crypto_denied if {
	inp := object.union(base, {"metadata": {"is_ai_disclosed": true, "crypto_alg": "md5"}})
	"Crypto check: algorithm not on the approved list" in main.reasons with input as inp
}

test_approved_sig_alg_allowed if {
	main.allow with input as object.union(base, {"metadata": {"is_ai_disclosed": true, "crypto_sig_alg": "ed25519"}})
}

test_developer_scope_terminal_denied if {
	inp := object.union(base, {"scope": "developer", "action_name": "terminal_command"})
	not main.allow with input as inp
}

test_developer_scope_other_allowed if {
	main.allow with input as object.union(base, {"scope": "developer", "action_name": "documentation_update"})
}

test_restricted_scope if {
	main.allow with input as object.union(base, {"scope": "restricted"})
	not main.allow with input as object.union(base, {"scope": "restricted", "action_name": "send_email"})
}

test_owasp_reason_flows_up if {
	inp := object.union(base, {"action_name": "eval"})
	some r in main.reasons with input as inp
	startswith(r, "OWASP ASI05")
}

test_education_reason_flows_up if {
	inp := object.union(base, {"scope": "education", "action_name": "detect_emotion"})
	not main.allow with input as inp
	"Education check: emotion recognition action blocked" in main.reasons with input as inp
}

test_decision_object if {
	main.decision.allow with input as base
}
