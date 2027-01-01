#!/usr/bin/env bash
# Copyright 2026 Ix Infrastructure Inc.
#
# A minimal Peer2Peer bot using the p2p CLI's JSON interface.
# Needs bash 4+ and jq. See README.md and docs/clients.md.
set -euo pipefail

SID="${P2P_BOT_SID:-s-bash-bot-$$}"
CIRCLE="${P2P_BOT_CIRCLE:-}"
P2P_BIN="${P2P_BIN:-p2p}"
TURN_CAP="${TURN_CAP:-3}"
TURN_WINDOW="${TURN_WINDOW:-600}"
ADDS=()

usage() {
  cat <<'EOF'
Usage: bot.sh (--circle <cid> | --add <user>...) [options]
  --sid <sid>          session id (default: P2P_BOT_SID or s-bash-bot-<pid>)
  --circle <cid>       share the session with this circle id (or P2P_BOT_CIRCLE)
  --add <user>         add this user to the session roster (repeatable)
  --p2p <path>         p2p CLI path (default: P2P_BIN or p2p on PATH)
  --turn-cap <n>       maximum replies per sender per window (default: 3)
  --turn-window <sec>  turn-cap window in seconds (default: 600)
  -h, --help           show this help
EOF
}

while (($# > 0)); do
  case "$1" in
    --sid) SID="${2:?--sid needs a value}"; shift 2 ;;
    --circle) CIRCLE="${2:?--circle needs a value}"; shift 2 ;;
    --add) ADDS+=("${2:?--add needs a value}"); shift 2 ;;
    --p2p) P2P_BIN="${2:?--p2p needs a value}"; shift 2 ;;
    --turn-cap) TURN_CAP="${2:?--turn-cap needs a value}"; shift 2 ;;
    --turn-window) TURN_WINDOW="${2:?--turn-window needs a value}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'bot.sh: unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$CIRCLE" && ${#ADDS[@]} -eq 0 ]]; then
  printf 'bot.sh: share the session with --circle <cid> or --add <user>\n' >&2
  usage >&2
  exit 2
fi
if ! [[ "$TURN_CAP" =~ ^[0-9]+$ ]] || (( TURN_CAP < 1 )); then
  printf 'bot.sh: --turn-cap must be a positive integer\n' >&2
  exit 2
fi
if ! [[ "$TURN_WINDOW" =~ ^[0-9]+$ ]] || (( TURN_WINDOW < 1 )); then
  printf 'bot.sh: --turn-window must be a positive integer\n' >&2
  exit 2
fi
if ! command -v jq >/dev/null 2>&1; then
  printf 'bot.sh: jq is required but was not found on PATH\n' >&2
  exit 1
fi

p2p_cli() {
  "$P2P_BIN" "$@"
}

# Frame peer text as escaped, inert data for logs.
frame_peer() {
  local addr text
  addr="$(printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g')"
  text="$(printf '%s' "$2" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g')"
  printf '<peer-message from="p2p:%s">%s</peer-message>\n' "$addr" "$text"
}

# One field from a JSON watch line; empty on error.
jq_field() {
  jq -r "$1 // empty" <<<"$2" 2>/dev/null || true
}

declare -A TURNS=()
LAST_TURN_COUNT=0
allow_turn() {
  local uid="$1" now cutoff ts kept="" count=0
  local -a stamps=()
  now="$(date +%s)"
  cutoff=$(( now - TURN_WINDOW ))
  read -r -a stamps <<<"${TURNS["$uid"]:-}" || true
  for ts in "${stamps[@]}"; do
    if (( ts > cutoff )); then
      kept="${kept}${kept:+ }${ts}"
      count=$(( count + 1 ))
    fi
  done
  if (( count >= TURN_CAP )); then
    TURNS["$uid"]="$kept"
    return 1
  fi
  kept="${kept}${kept:+ }${now}"
  TURNS["$uid"]="$kept"
  LAST_TURN_COUNT=$(( count + 1 ))
  return 0
}

roster=(session roster "$SID")
if [[ -n "$CIRCLE" ]]; then
  roster+=(--circle "$CIRCLE")
fi
for user in ${ADDS[@]+"${ADDS[@]}"}; do
  roster+=(--add "$user")
done
if ! p2p_cli "${roster[@]}" --json >/dev/null; then
  printf 'bot.sh: session roster failed\n' >&2
  exit 1
fi
if ! p2p_cli status --session "$SID" --state idle --json >/dev/null; then
  printf 'bot.sh: status failed\n' >&2
  exit 1
fi

printf 'bot ready: session %s\n' "$SID"

tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/p2p-bash-bot.XXXXXX")"
fifo="$tmpdir/watch"
mkfifo "$fifo"
watch_pid=""
cleanup() {
  if [[ -n "$watch_pid" ]]; then
    kill "$watch_pid" 2>/dev/null || true
    wait "$watch_pid" 2>/dev/null || true
  fi
  rm -rf -- "$tmpdir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

p2p_cli watch --session "$SID" --jsonl >"$fifo" &
watch_pid=$!

# Read from a FIFO, not a pipeline, so the turn counters live in this shell.
while IFS= read -r line; do
  [[ -n "$line" ]] || continue
  kind="$(jq_field '.kind' "$line")"
  [[ "$kind" == "p2p.message" ]] || continue

  uid="$(jq_field '.from.userId' "$line")"
  addr="$(jq_field '.from.address' "$line")"
  self_flag="$(jq_field '.from.self' "$line")"
  text="$(jq_field '.text' "$line")"
  event_own="$(jq_field '.own' "$line")"
  their_sid="$(jq_field '.sid' "$line")"
  from_ref="$(jq_field '.fromRef' "$line")"
  [[ -n "$addr" ]] || addr="${uid:-unknown}"

  printf 'received '
  frame_peer "$addr" "$text"

  if [[ -z "$uid" ]]; then
    printf 'held message from p2p:%s: missing sender identity\n' "$addr"
    continue
  fi

  trusted="false"
  if [[ "$self_flag" != "true" ]]; then
    if ! trusted="$(p2p_cli trust check "$uid" --json 2>/dev/null | jq -r '.trusted // false' 2>/dev/null)"; then
      trusted="false"
    fi
  else
    trusted="true"
  fi
  if [[ "$trusted" != "true" ]]; then
    printf 'held message from p2p:%s: sender is not trusted\n' "$addr"
    continue
  fi

  # Reply to the sender's session when the event names it, else the sender.
  target="$uid"
  if [[ "$self_flag" == "true" ]]; then
    if [[ -n "$from_ref" ]]; then
      target="$uid [$from_ref]"
    fi
  elif [[ "$event_own" == "$uid" && -n "$their_sid" ]]; then
    target="$uid/$their_sid"
  fi

  if ! allow_turn "$uid"; then
    printf 'held message from p2p:%s: turn cap reached\n' "$addr"
    continue
  fi

  reply="ack $SID: message received"
  if ! printf '%s' "$reply" | p2p_cli send --from-session "$SID" --to "$target" --stdin --json >/dev/null 2>&1; then
    printf 'send to p2p:%s failed\n' "$addr" >&2
    continue
  fi
  printf 'replied to p2p:%s (%s/%s this window)\n' "$addr" "$LAST_TURN_COUNT" "$TURN_CAP"
done <"$fifo"

wait "$watch_pid"
