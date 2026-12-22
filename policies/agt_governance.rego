# METADATA
# title: AGT telemetry boundary
# description: |
#   Uses telemetry produced by the Agent Governance Toolkit (homoglyphs,
#   honeytokens, token count, drift and entropy scores) to gate actions, with
#   administrative actions bound to a trusted audit role.
package agentrust.io.governance

default allow := false

allow if {
	not input.agt.telemetry.has_homoglyphs
	not input.agt.telemetry.honeytoken_tripped
	evaluate_actor_boundary
}

# Context overload (ASI06) and slow semantic drift.
evaluate_actor_boundary if {
	input.agt.telemetry.token_count <= 20000
	input.agt.telemetry.drift_score < 0.75
	validate_action_privilege
}

validate_action_privilege if {
	not input.agt.action.is_administrative
	input.agt.telemetry.entropy_score < 0.50
}

validate_action_privilege if {
	input.agt.action.is_administrative
	input.agt.actor.role == "audit_agent"
	input.agt.actor.trust_score >= 0.90
}
