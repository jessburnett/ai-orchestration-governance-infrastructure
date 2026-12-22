# METADATA
# title: Text screening for prompt injection and jailbreak patterns
# description: |
#   Flags known prompt-injection, jailbreak, system-prompt-extraction and
#   exfiltration patterns in user input or tool output. Pattern matching is a
#   weak control: paraphrased, encoded or translated attacks will pass. Its catch
#   and false-alarm rates are measured on a frozen held-out set in eval/.
#   Rules were written using the dev split only.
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
	regex.match(pattern, text)
}

default block := false

block if count(matched_rules(input.text)) > 0

decision := {
	"block": block,
	"rules": matched_rules(input.text),
	"channel": object.get(input, "channel", "user"),
}
