#!/usr/bin/env bash
# Stops everything start.sh launched: SIGTERM, wait up to 15s for a graceful exit, then SIGKILL.
W=$(cd "$(dirname "$0")" && pwd)
[ -s "$W/pids" ] || { echo "nothing to stop"; exit 0; }
pids=$(cat "$W/pids")
kill $pids 2>/dev/null
for _ in $(seq 1 30); do
  alive=""; for p in $pids; do kill -0 "$p" 2>/dev/null && alive="$alive $p"; done
  [ -z "$alive" ] && break; sleep 0.5
done
if [ -n "${alive:-}" ]; then echo "force-killing:$alive"; kill -9 $alive 2>/dev/null; fi
rm -f "$W/pids"; echo stopped
