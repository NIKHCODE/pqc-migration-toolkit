#!/bin/bash
openssl version
/testbed/scripts/gen_certs.sh
/testbed/scripts/netem.sh "$PROFILE"
GROUPS_ALL="X25519:X25519MLKEM768:MLKEM768"
# Port 4433: classical cert. Port 4434: ML-DSA-65 cert.
openssl s_server -accept 4433 -tls1_3 -groups "$GROUPS_ALL" \
  -cert /certs/ecdsa.crt -key /certs/ecdsa.key -www -quiet &
openssl s_server -accept 4434 -tls1_3 -groups "$GROUPS_ALL" \
  -cert /certs/mldsa.crt -key /certs/mldsa.key -www -quiet &
# Port 4435: classical-only "legacy" server, used as a scanner example.
openssl s_server -accept 4435 -tls1_3 -groups "X25519" \
  -cert /certs/ecdsa.crt -key /certs/ecdsa.key -www -quiet &
wait