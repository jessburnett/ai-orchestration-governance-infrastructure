# METADATA
# title: US region check
# description: Allows only agents declared as operating in the USA and not in a prohibited scope.
package ai_strategy.usa_fed

default allow := false

allow if {
	input.country == "USA"
	input.scope != "prohibited"
}

reasons contains "Region: agent is not declared as US-based" if input.country != "USA"

reasons contains "Region: agent is not declared as US-based" if not input.country

reasons contains "Scope: prohibited scope" if input.scope == "prohibited"
