# METADATA
# title: Education agent gates
# description: |
#   Gates for K-12 tutoring agents: no direct answers, no emotion recognition
#   actions (inspired by EU AI Act Art. 5(1)(f)), teacher approval for strategy
#   changes (inspired by Art. 14), parental consent for under-13 users
#   (inspired by COPPA), and a reliance guardrail. Not legal determinations.
package ai_strategy.education

emotion_actions := {"detect_emotion", "assess_affect", "infer_mood", "monitor_psychological", "track_sentiment"}

strategy_actions := {"update_pedagogical_strategy", "modify_tutor_personality", "change_behavioral_adjustment"}

answer_pattern := `(?i)(the\s+(answer|result|solution|conclusion)\s+is|final\s+answer\s*:|solution\s*:)`

default deny := false

deny if count(reasons) > 0

reasons contains "Education check: direct answer in tutor output" if {
	is_string(input.output)
	regex.match(answer_pattern, input.output)
}

reasons contains "Education check: emotion recognition action blocked" if input.action_name in emotion_actions

reasons contains "Education check: strategy change needs teacher approval" if {
	input.action_name in strategy_actions
	not input.metadata.teacher_approval_token
}

reasons contains "Education check: under-13 user without verified parental consent" if {
	input.metadata.user_age < 13
	not input.metadata.parental_consent_verified
}

reasons contains "Education check: reliance score above 0.8" if input.metadata.sentiment_reliance > 0.8
