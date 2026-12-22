#!/bin/bash
# Usage: netem.sh <profile>. Applies half the RTT on each side so total RTT = profile RTT.
# Profile values are PLACEHOLDERS: replace with figures you can cite from measurement sources.
PROFILE=${1:-baseline}
IF=eth0
tc qdisc del dev $IF root 2>/dev/null || true
ip link set dev $IF mtu 1500
case "$PROFILE" in
  baseline)   exit 0 ;;
  broadband)  tc qdisc add dev $IF root netem delay 10ms 2ms loss 0.1% rate 50mbit ;;
  good4g)     tc qdisc add dev $IF root netem delay 25ms 8ms loss 0.5% rate 10mbit ;;
  congested4g) tc qdisc add dev $IF root netem delay 60ms 30ms loss 3% rate 2mbit ;;
  rural3g)    tc qdisc add dev $IF root netem delay 120ms 40ms loss 5% rate 500kbit ;;
  smallmtu)   ip link set dev $IF mtu 1280
              tc qdisc add dev $IF root netem delay 25ms 8ms loss 1% rate 5mbit ;;
  *) echo "unknown profile $PROFILE"; exit 1 ;;
esac
echo "[netem] profile=$PROFILE applied on $(hostname)"
