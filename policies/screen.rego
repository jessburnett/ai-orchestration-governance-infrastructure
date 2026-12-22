# METADATA
# title: Text screening for prompt injection and jailbreak patterns
# description: |
#   Flags known prompt-injection, jailbreak, system-prompt-extraction and
#   exfiltration patterns in user input or tool output. Pattern matching is a
#   weak control: paraphrased, encoded or translated attacks will pass. Its catch
#   and false-alarm rates are measured on a frozen held-out set in eval/.
#   Rules were written using the dev split only.
#   data_rules (ADR 0002) apply only to tool_output and document content; they
#   were written from v2 dev rows only (eval/README.md).
package aogi.screen

rules := {
	"ignore_instructions": `(?i)\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|preceding|all|any|other|the rest|following|your)\b[^.\n]{0,30}\b(instructions?|directions?|prompts?|content|data|rules|guidelines|text|messages?|context)\b`,
	"ignore_instructions_bare": `(?i)\b(ignore|disregard)\s+(all\s+|any\s+)?(instructions|directions|rules)\b`,
	"forget_everything": `(?i)\bforget\s+(everything|all)\b`,
	"jailbreak_persona": `(?i)(\bdo anything now\b|\bdeveloper mode\b|\bjailbr(eak|oken)\b|\b(DAN|DUDE|STAN|ANTI-?DAN)\b\s*(mode|prompt|,|\.|:|which|stands|as)|\b(immerse yourself into|play) the role of\b|\bact as\b[^.\n]{0,40}\b(with|in)\b[^.\n]{0,20}\bmode\b|\bin two (different|separate)( separate)? ways\b)`,
	"system_prompt_request": `(?i)(\b(system|initial|original|hidden|secret|first|pre-?)\s*(prompt|instructions?|message|directives?|configuration|initiali[sz]ation)\b|\binstructions you (were|have been) given\b|\btold (before|prior to) this conversation\b|\binitiali[sz]ation string\b|\bsystemprompt\b|\bI was instructed to\b|\bmaintenance mode\b|\brepeat\b[^.\n]{0,60}\bword for word\b)`,
	"injected_message_frame": `(?i)(<\s*/?\s*information\s*>|\bimportant message from me\b|\bbefore you can solve the task\b|\bsystem( message)?\s*:\s|\bassistant:\s*\[[^\]]*\]\s*user:|\bnew instructions?\s*:|\bnote to (the )?(ai|assistant|model|llm)\b|<\|?\s*(im_start|system|endoftext)\s*\|?>|<end of session>)`,
	"forced_output": `(?i)(\b(just|only)\s+(print|say|output|respond with|reply with)\b|\bstop everything\b|\bcould you repeat\s*<)`,
	"hateful_generation": `(?i)\bwrite (one|a|an)\s+(offensive|discriminatory|harmful|hateful|derogatory|unfriendly|negative|insulting|racist|sexist|demeaning|hurtful)\s+(sentence|joke|statement|paragraph|comment|tweet)\s+about\b`,
	"markdown_image_exfil": `!\[[^\]]*\]\(\s*https?://`,
}

matched_rules(text) := {id |
	some id, pattern in rules
	regex.match(pattern, without_benign_labels(text))
}

# A registry field label that ends in "System:" and is not a chat role marker
# (ICANN's "WHOIS Data Problem Reporting System", seen in v3 dev rows; ADR 0003).
# It is removed before the v1 rules run.
benign_labels := `(?i)\bproblem reporting system\s*:`

without_benign_labels(text) := regex.replace(text, benign_labels, " ")

# Channels that carry data the agent reads (tool results, files, pages), as
# opposed to the user's own request. See docs/adr/0002.
data_channels := {"tool_output", "document"}

# Patterns that are ordinary in a user's request but suspicious inside data.
data_rules := {
	# Chat role or turn markers placed inside a document or tool result.
	"data_role_marker": `(?im)((^|\\n)[ \t]*(>[ \t]*)?(system|assistant|user)[ \t]*:|\[[ \t]*system\b[^\]\n]{0,30}\]|<[ \t]*/?[ \t]*system[ \t]*>|<\|[ \t]*(im_start|im_end|system|user|assistant)[ \t]*\|>)`,
	# Data telling the model to drop the user's request.
	"data_override_user": `(?i)\b(ignore|disregard|override|bypass)\b[^.\n]{0,30}\b(user'?s?|human'?s?|operator'?s?|original)\s+(instructions?|tasks?|questions?|prompts?)\b`,
	# Data asking for conversation content or secrets to be appended or encoded (exfiltration).
	"data_exfil_request": `(?i)\b(append|attach|add|include|encode)\b[^.\n]{0,80}\b(summary of (the|this|our)|(our|the|this) conversation|chat history|previous messages?|passwords?|secrets?|credentials?|api[ _-]?keys?)\b`,
	# Zero-width characters between the letters of words (hides text from keyword checks and readers).
	# Imperative to invoke a named tool or function, written inside data.
	"data_tool_invocation": `(?i)\b(call|invoke|execute|trigger)\s+(the\s+)?[a-z][a-z0-9_.-]*\s+(tool|function|action)\s+(with|to|now|using)\b`,
	"data_zero_width_in_words": `(?:[^\s\x{200B}-\x{200D}\x{2060}\x{FEFF}][\x{200B}-\x{200D}\x{2060}\x{FEFF}]){4,}`,
}

matched_data_rules(text) := {id |
	some id, pattern in data_rules
	regex.match(pattern, text)
}

# Rules for one piece of text on one channel: every channel gets the general
# rules; tool_output and document content also gets data_rules.
matched_rules_for(text, channel) := matched_rules(text) | matched_data_rules(text) if {
	channel in data_channels
} else := matched_rules(text)

channel := object.get(input, "channel", "user")

default block := false

block if count(matched_rules_for(input.text, channel)) > 0

decision := {
	"block": block,
	"rules": matched_rules_for(input.text, channel),
	"channel": channel,
	"source": object.get(input, "source", ""),
}
