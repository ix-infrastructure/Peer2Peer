#!/bin/sh
# Copyright 2026 Ix Infrastructure Inc.
#
# Replays an inbound-buffer attack (container-flood.mjs: load.mjs's near-limit
# frame flood by default) against a relay inside a
# container with deploy/relay/compose.yaml's limits (512 MB memory, no swap,
# 1 CPU) on Linux, where kernel socket buffers count toward the limit and an
# overrun is an OOM kill rather than a number. docs/relay-capacity.md has the
# results.
#
#   (cd packages/core && npm ci && npm run build)
#   cd packages/relay && npm ci && npm run build
#   sh bench/container-flood.sh                       # compose.yaml's TCP receive buffers
#   SYSCTL= sh bench/container-flood.sh               # the kernel's default buffers
#   ATTACK=fragments sh bench/container-flood.sh      # 4,000 connections each growing an unfinished message
#   ATTACK=hold SECS=60 RELAY_ENV="LIMIT_MAX_CONNECTIONS=1500 LIMIT_MAX_UNAUTH_CONNECTIONS=500" \
#     sh bench/container-flood.sh                     # the memory worst case at relay.env.example's limits
#   REPO=/path/to/another/checkout sh bench/container-flood.sh   # another build of the relay (e.g. main)
#
# The driver (container-flood.mjs) runs in a second container that shares the
# relay container's network namespace, so nothing but loopback is in the
# path and nothing listens outside it. Both containers are removed at the end.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "${REPO:-$here/../../..}" && pwd)
IMAGE=${IMAGE:-node:22.23.2-bookworm-slim@sha256:48e4b67d85f87bd551df43704e24d252f56cc5f8e9718841aace50f19948f0f9}
SYSCTL=${SYSCTL-net.ipv4.tcp_rmem=4096 16384 32768}
ATTACK=${ATTACK:-near-limit}
SECS=${SECS:-20}
# Extra relay settings, e.g. RELAY_ENV="LIMIT_MAX_CONNECTIONS=1500 LIMIT_MAX_UNAUTH_CONNECTIONS=500".
RELAY_ENV=${RELAY_ENV:-}
envs=""
for kv in $RELAY_ENV; do envs="$envs -e $kv"; done
NAME=p2p-relay-flood-$$
SAMPLES=$(mktemp)

cleanup() {
  [ -n "${SAMPLER:-}" ] && kill "$SAMPLER" 2>/dev/null || true
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  rm -f "$SAMPLES"
}
trap cleanup EXIT INT TERM

docker run -d --name "$NAME" -m 512m --memory-swap 512m --cpus 1.0 ${SYSCTL:+--sysctl "$SYSCTL"} \
  -e PORT=8080 -e HOST=127.0.0.1 -e METRICS_HOST=127.0.0.1 -e METRICS_PORT=9464 -e DEBUG_STATS=1 -e TRUST_PROXY=1 \
  -e DB_PATH=/tmp/relay.db -e RELAY_URL=wss://relay.load.test/v3 -e LOG_LEVEL=warn $envs \
  -v "$REPO:/app:ro" "$IMAGE" node /app/packages/relay/dist/bin.js >/dev/null
i=0
until docker exec "$NAME" node -e "fetch('http://127.0.0.1:8080/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))" >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -lt 50 ] || { echo "relay did not start" >&2; docker logs "$NAME" >&2; exit 1; }
done

# The container's own memory accounting (cgroup v2), sampled for as long as it runs.
(
  while out=$(docker exec "$NAME" sh -c 'echo "current=$(cat /sys/fs/cgroup/memory.current) $(grep -E "^(anon|sock) " /sys/fs/cgroup/memory.stat | tr " " "=" | tr "\n" " ")"' 2>/dev/null); do
    case $out in current=*) echo "$out" >>"$SAMPLES" ;; *) break ;; esac
  done
) &
SAMPLER=$!

# The driver comes from this checkout (its relay package mounted whole, for node_modules), whichever relay REPO holds.
docker run --rm --network "container:$NAME" -v "$here/../../..:/driver:ro" "$IMAGE" \
  node /driver/packages/relay/bench/container-flood.mjs 8080 9464 "$SECS" "$ATTACK" || true

kill "$SAMPLER" 2>/dev/null || true
SAMPLER=
echo "cgroup peak (MiB): $(awk '{ for (i = 1; i <= NF; i++) { split($i, a, "="); if (a[2] > m[a[1]]) m[a[1]] = a[2] } } END { for (k in m) printf "%s %d  ", k, m[k] / 1048576 }' "$SAMPLES")"
echo "container: $(docker inspect -f 'running={{.State.Running}} oomKilled={{.State.OOMKilled}}' "$NAME")"
