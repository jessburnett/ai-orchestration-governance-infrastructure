package main_test

import data.main

test_good_config if {
	count(main.deny) == 0 with input as {
		"allowed_intents": ["a", "b"],
		"high_risk_intents": ["a"],
		"egress_blocked_patterns": ["http://"],
	}
}

test_high_risk_must_be_allowed if {
	"high-risk intent c is not in allowed_intents" in main.deny with input as {
		"allowed_intents": ["a"],
		"high_risk_intents": ["c"],
		"egress_blocked_patterns": ["http://"],
	}
}

test_missing_key if {
	"governance.json is missing allowed_intents" in main.deny with input as {
		"high_risk_intents": [],
		"egress_blocked_patterns": ["x"],
	}
}

test_empty_and_non_string_patterns if {
	"egress_blocked_patterns must not be empty" in main.deny with input as {
		"allowed_intents": [], "high_risk_intents": [], "egress_blocked_patterns": [],
	}
	"egress pattern 1 must be a string" in main.deny with input as {
		"allowed_intents": [], "high_risk_intents": [], "egress_blocked_patterns": [1],
	}
}
