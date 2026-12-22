# Alpine 3.22 ships OpenSSL 3.5 (native ML-KEM / ML-DSA). Verify with: openssl version
FROM alpine:3.22
RUN apk add --no-cache openssl iproute2 iproute2-tc tcpdump python3 bash
WORKDIR /testbed
COPY scripts/ /testbed/scripts/
COPY bench/ /testbed/bench/
RUN chmod +x /testbed/scripts/*.sh
