# METADATA
# title: Cryptography policy
# description: Approved algorithm lists, plus a local rule that high-risk agents may not use sha256.
package ai_strategy.crypto

approved_hash_algs := {"sha256", "sha512", "blake2b"}

approved_sig_algs := {"hmac_sha256", "ed25519"}

# Local policy choice (not a standard): high-risk agents use stronger hashes.
deny_legacy_crypto if {
	input.risk_tier == "High"
	input.metadata.crypto_alg == "sha256"
}

allow_crypto if {
	input.metadata.crypto_alg in approved_hash_algs
	not deny_legacy_crypto
}

allow_crypto if {
	input.metadata.crypto_sig_alg in approved_sig_algs
	not deny_legacy_crypto
}

allow_crypto if {
	not input.metadata.crypto_alg
	not input.metadata.crypto_sig_alg
}

reasons contains "Crypto check: algorithm not on the approved list" if {
	not allow_crypto
	not deny_legacy_crypto
}

reasons contains "Quantum Risk policy: high-risk agent must not use sha256" if deny_legacy_crypto
