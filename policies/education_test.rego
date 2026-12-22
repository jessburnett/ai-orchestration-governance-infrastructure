package ai_strategy.education_test

import data.ai_strategy.education

test_direct_answer_blocked if {
	education.deny with input as {"output": "The answer is 42", "metadata": {}}
}

test_hint_allowed if {
	not education.deny with input as {"output": "What happens if you multiply both sides by 2?", "metadata": {}}
}

test_strategy_change_needs_teacher if {
	education.deny with input as {"action_name": "modify_tutor_personality", "metadata": {}}
	not education.deny with input as {"action_name": "modify_tutor_personality", "metadata": {"teacher_approval_token": "t"}}
}

test_under_13_needs_consent if {
	education.deny with input as {"metadata": {"user_age": 11}}
	not education.deny with input as {"metadata": {"user_age": 11, "parental_consent_verified": true}}
}

test_reliance_guardrail if {
	education.deny with input as {"metadata": {"sentiment_reliance": 0.9}}
}
