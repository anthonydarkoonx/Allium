#!/usr/bin/env bash
# Local Allium test network on loopback: authority + guard + 3 middles + 2 exits + SOCKS client.
# Usage: ./start.sh   (then: curl --socks5-hostname 127.0.0.1:9050 http://example.com)
#        ./stop.sh    (stops everything this script started)
# Uses --allow-unpinned-authority / --allow-open-authority / --min-guard-age 0: demo settings only.
set -euo pipefail
W=$(cd "$(dirname "$0")" && pwd); ROOT=$(dirname "$W")
A=$ROOT/Authority/target/release/allium-authority-cli
R=$ROOT/Relays/target/release/allium-relay-cli
C=$ROOT/Client/target/release/allium
for b in "$A" "$R" "$C"; do [ -x "$b" ] || { echo "missing $b -- run ./build.sh all --release" >&2; exit 1; }; done
if [ -s "$W/pids" ] && xargs kill -0 < "$W/pids" 2>/dev/null; then echo "testnet already running (./stop.sh first)" >&2; exit 1; fi
mkdir -p "$W/keys" "$W/logs"; : > "$W/pids"
AUTH=127.0.0.1:9000; SOCKS=127.0.0.1:9050

launch() { local log=$1; shift; nohup "$@" >"$W/logs/$log.log" 2>&1 < /dev/null & echo $! >> "$W/pids"; }
relay() { local role=$1 n=$2 ip=$3 port=$4; shift 4
  launch "$n" "$R" "$role" --bind "$ip:$port" --identity-file "$W/keys/$n.key" --allow-private-extend \
    --authority "$AUTH" --allow-unpinned-authority --publish-interval "${PUBLISH_INTERVAL:-600}" --name "$n" "$@"; }
wait_for() { local f=$1 pat=$2 i; for i in $(seq 1 60); do grep -q -- "$pat" "$f" 2>/dev/null && return 0; sleep 0.5; done; return 1; }

launch auth "$A" authority --bind "$AUTH" --identity-file "$W/keys/auth.key" --allow-open-authority --allow-private-extend --name auth
wait_for "$W/logs/auth.log" "listening on" || { echo "authority did not start (see $W/logs/auth.log)" >&2; "$W/stop.sh"; exit 1; }
relay guard  guard  127.10.0.1 9010
relay middle mid0   127.20.0.1 9011
relay middle mid1   127.60.0.1 9012
relay middle mid2   127.70.0.1 9013
relay exit   exit0  127.30.0.1 9014 --allow-ports 80,443
relay exit   exit1  127.40.0.1 9015 --allow-ports 80,443
for n in guard mid0 mid1 mid2 exit0 exit1; do
  wait_for "$W/logs/$n.log" "published descriptor" || { echo "$n never published (see $W/logs/$n.log)" >&2; "$W/stop.sh"; exit 1; }
done
# Relays learn about each other from the authority on their next refresh, so give the directory a
# moment to settle before the client asks a middle to extend to an exit; retry once if it races.
sleep 6
for attempt in 1 2 3; do
  launch client "$C" client --authority "$AUTH" --allow-unpinned-authority --min-guard-age 0
  if wait_for "$W/logs/client.log" "Ctrl-C to stop"; then break; fi
  [ "$attempt" = 3 ] && { echo "client did not come up (see $W/logs/client.log)" >&2; "$W/stop.sh"; exit 1; }
  kill "$(tail -1 "$W/pids")" 2>/dev/null; sleep 3
done
echo "testnet up: authority $AUTH, 1 guard, 3 middles, 2 exits; SOCKS5 proxy on $SOCKS"
