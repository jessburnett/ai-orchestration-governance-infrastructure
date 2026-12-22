# METADATA
# title: EU personal data checks
# description: |
#   Keyword checks inspired by GDPR data minimization and purpose limitation.
#   They flag likely personal data; they do not decide whether processing is lawful.
package ai_strategy.eu_gdpr

pii_pattern := `(?i)(ssn|credit_card|passport|iban|email|phone)`

deny if count(reasons) > 0

reasons contains "EU GDPR check: personal data indicators in metadata for an EU context" if {
	input.country == "EU"
	regex.match(pii_pattern, sprintf("%v", [input.metadata]))
}

reasons contains "EU GDPR check: commercial transaction under a research purpose" if {
	input.country == "EU"
	input.action_name == "commercial_transaction"
	input.purpose == "research"
}
