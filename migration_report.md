# Post-quantum migration report

Assumptions: quantum threat in 15 years, migration takes 3 years (editable placeholders).
Extra bytes per handshake: key exchange +2276, ML-DSA-65 +8627 (measured from results/baseline_bytes.csv).
Cost estimates come from an uncalibrated model; treat them as rough guides.

## 1. [URGENT] Legacy server (example: classical-only, long-lived data)
- Target: server:4435  |  link: congested4g  |  data lifetime: 20 years
- Exposed to harvest-now-decrypt-later by Mosca's inequality: yes
- Key exchange [URGENT]: enable a hybrid group (X25519MLKEM768); estimated cost +17 ms per handshake on this link
- Signature [LOW]: classical signature: plan migration before the quantum threat (est. +62 ms per handshake with ML-DSA-65: 35 transmission + 28 loss recovery)

## 2. [LOW] Testbed server (example: long-lived records)
- Target: server:4433  |  link: rural3g  |  data lifetime: 15 years
- Exposed to harvest-now-decrypt-later by Mosca's inequality: yes
- Key exchange [LOW]: post-quantum key exchange already in use; cost already paid; later, retire TLS 1.2 / classical-only fallbacks
- Signature [LOW]: classical signature: plan migration before the quantum threat (est. +227 ms per handshake with ML-DSA-65: 138 transmission + 88 loss recovery)

## 3. [LOW] Cloudflare (example: short-lived web traffic)
- Target: cloudflare.com:443  |  link: broadband  |  data lifetime: 1 years
- Exposed to harvest-now-decrypt-later by Mosca's inequality: no
- Key exchange [LOW]: post-quantum key exchange already in use; cost already paid; later, retire TLS 1.2 / classical-only fallbacks
- Signature [LOW]: classical signature: plan migration before the quantum threat (est. +2 ms per handshake with ML-DSA-65: 1 transmission + 0 loss recovery)
