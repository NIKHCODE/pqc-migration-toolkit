#!/bin/bash
while [ ! -f /certs/.ready ]; do sleep 1; done
sleep 2
openssl version
/testbed/scripts/netem.sh "$PROFILE"
# Optional packet capture for byte counts: analyse later with tshark on the host.
tcpdump -i eth0 -w "/results/${PROFILE}.pcap" "tcp port 4433 or tcp port 4434" 2>/dev/null &
sleep 1
python3 /testbed/bench/run_bench.py
sleep 3
pkill tcpdump || true
