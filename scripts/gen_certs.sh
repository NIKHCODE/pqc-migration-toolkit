#!/bin/bash
# Generates two self-signed certs: classical (ECDSA P-256) and post-quantum (ML-DSA-65).
set -e
cd /certs
[ -f .ready ] && exit 0
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout ecdsa.key -out ecdsa.crt -days 30 -subj "/CN=server"  -addext "subjectAltName=DNS:server"
openssl req -x509 -newkey ML-DSA-65 -nodes \
  -keyout mldsa.key -out mldsa.crt -days 30 -subj "/CN=server" -addext "subjectAltName=DNS:server"
touch .ready
