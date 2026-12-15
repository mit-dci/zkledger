#!/usr/bin/env bash
# Network profiles for RQ5/RQ8 on testbed T2 (one network namespace or
# container per party). Apply the profile on the egress of EVERY party's
# interface: each direction then adds delay/2, so a round trip between two
# parties adds the full RTT.
#
#   netem.sh apply <iface> <rtt_ms> [jitter_pct] [loss_pct] [rate_mbit]
#   netem.sh clear <iface>
#   netem.sh show  <iface>
#
# Examples (matching Table "Factors and levels"):
#   netem.sh apply eth0 50              # WAN, 50 ms RTT
#   netem.sh apply eth0 50 10 0.1       # + 10% jitter, 0.1% loss
#   netem.sh apply eth0 100 0 0 100     # 100 ms RTT, 100 Mb/s cap
#
# Requires root (or CAP_NET_ADMIN in the namespace) and iproute2.
set -euo pipefail

usage() { sed -n '2,16p' "$0"; exit 2; }

cmd=${1:-}; iface=${2:-}
[[ -n "$cmd" && -n "$iface" ]] || usage

case "$cmd" in
  clear)
    tc qdisc del dev "$iface" root 2>/dev/null || true
    ;;
  show)
    tc -s qdisc show dev "$iface"
    ;;
  apply)
    rtt=${3:?rtt_ms required}; jit=${4:-0}; loss=${5:-0}; rate=${6:-0}
    # one-way delay and jitter (pareto-normal keeps the tail realistic)
    delay=$(awk -v r="$rtt" 'BEGIN{printf "%.3f", r/2}')
    jitter=$(awk -v r="$rtt" -v j="$jit" 'BEGIN{printf "%.3f", r/2*j/100}')
    tc qdisc del dev "$iface" root 2>/dev/null || true
    netem="delay ${delay}ms"
    if awk -v j="$jitter" 'BEGIN{exit !(j>0)}'; then
      netem="$netem ${jitter}ms distribution paretonormal"
    fi
    if awk -v l="$loss" 'BEGIN{exit !(l>0)}'; then
      netem="$netem loss ${loss}%"
    fi
    # large limit: netem's default queue (1000 pkts) drops bursts at high RTT
    netem="$netem limit 100000"
    if awk -v r="$rate" 'BEGIN{exit !(r>0)}'; then
      # netem as root, token bucket as child for the bandwidth cap
      # shellcheck disable=SC2086
      tc qdisc add dev "$iface" root handle 1: netem $netem
      tc qdisc add dev "$iface" parent 1: handle 2: tbf rate "${rate}mbit" \
        burst 256kbit latency 400ms
    else
      # shellcheck disable=SC2086
      tc qdisc add dev "$iface" root netem $netem
    fi
    echo "applied on $iface: rtt=${rtt}ms jitter=${jit}% loss=${loss}% rate=${rate:-0}mbit"
    ;;
  *) usage ;;
esac
