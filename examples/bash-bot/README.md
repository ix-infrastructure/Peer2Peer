# Bash bot example

A small Bash bot that uses the `p2p` CLI's JSON interface (Path 1 in [docs/clients.md](../../docs/clients.md)). It joins with its own session, reads `p2p watch --jsonl`, and answers messages from the user's own devices or from trusted senders. Every other message is logged as held and not answered.

## Requirements

- `bash` 4 or newer
- `jq`
- `p2p` on your `PATH`, or its path in `--p2p` / `P2P_BIN`

## Run it

Pick a session id and share it with a circle or with the people who may message the bot:

```sh
# share the session with one or more people (repeat --add)
bash examples/bash-bot/bot.sh --sid s-bot --add p2p:<userId>

# or share it with a circle you are in
bash examples/bash-bot/bot.sh --sid s-bot --circle c_<circleId>
```

The script:

1. Runs `p2p session roster <sid> --add <user>` or `--circle <cid>`, then posts an idle status with `p2p status --session <sid> --state idle --json`.
2. Runs `p2p watch --session <sid> --jsonl` and reads the event stream line by line. It handles `p2p.message` events and ignores the rest.
3. Follows the hold rule. It answers only when `from.self` is true or `p2p trust check "$uid" --json | jq -r '.trusted // false'` prints `true`. A trust-check failure, a missing sender field, or an untrusted sender is logged as held and never answered.
4. Treats peer text as inert data. Variables are quoted, nothing is passed to `eval`, and peer text never appears in a command line. Peer text is only logged inside an escaped `<peer-message from="p2p:<address>">` frame. The reply is fixed text piped to `p2p send`'s stdin.
5. Replies with `p2p send --from-session <sid> --to <target> --stdin --json`. The target is the sender's `userId` unless the event belongs to the sender's own session, in which case it uses `<userId>/<sid>`; a reply to one of your own sessions uses the recorded session ref.
6. Caps turns at 3 replies per sender per 10 minutes (`--turn-cap`, `--turn-window`) so two bots cannot loop. Messages over the cap are logged as held.

Other options: `--sid` (or `P2P_BOT_SID`), `--circle` (or `P2P_BOT_CIRCLE`), and `--p2p` (or `P2P_BIN`). Run with `--help` for the full list.

The bot reads `watch` through a FIFO instead of a pipeline. A pipeline would run the `while` loop in a subshell, so the per-sender turn counters would reset on every line; the FIFO keeps the loop in this shell.

## Trust a sender

The bot never changes trust. The person adds or removes trust at their own terminal, using a full userId or `name@fingerprint` (never a bare name):

```sh
p2p trust add p2p:<their-userId>
# or: p2p trust add ann@k7f2-...
```

Before that, the sender's messages are held. After it, the next message is answered. Remove trust with `p2p trust remove p2p:<their-userId>`. Own devices (`from.self: true`) are always allowed.

## Inert peer text

A message containing shell syntax is logged and handled as data:

```text
received <peer-message from="p2p:ben@...">$(rm -rf ~) `id` "double"</peer-message>
replied to p2p:ben@... (2/3 this window)
```

The reply is always `ack <sid>: message received`, written to `p2p send --stdin`; the peer's text is never evaluated or placed in an argument. The same applies when the message is held: it is logged as framed data and nothing else happens.

## Try it against the local demo relay

From the repository root, build the demo prerequisites as described in [docs/demo/README.md](../../docs/demo/README.md), then run:

```sh
source docs/demo/demo-env.sh

ann setup --name ann --no-backup
cid=$(ann circle create api-team --json | json cid)
ann circle default "$cid"
code=$(ann invite ben --json | json code)
ben join "$code" --name ben --yes
ann friends
ann project share "$cid"
ben circle ls >/dev/null
ben project share
ann_id=$(ann whoami --json | json userId)
ben_id=$(ben whoami --json | json userId)

# Run the bot as Ann against the throwaway relay. On Windows, pass a p2p.cmd
# wrapper or an installed p2p on PATH instead of the bundle path.
P2P_HOME="$DEMO_DIR/ann" P2P_PERSON_TOKEN="$(cat "$DEMO_DIR/ann/cli/person.key")" \
  P2P_BIN="$DEMO_ROOT/mods/claude/peer2peer/bin/p2p.mjs" \
  bash examples/bash-bot/bot.sh --sid s-ann-bash-bot --add "$ben_id" &
sleep 2

# Ben can receive replies on session s-ben.
ben status --session s-ben --state idle --json >/dev/null
ben watch --session s-ben --jsonl > ben-watch.jsonl &

# Untrusted: the bot logs "held message ... sender is not trusted" and does not reply.
printf '%s' 'hello from ben' | ben send --from-session s-ben --to "$ann_id/s-ann-bash-bot" --stdin --json

# Trust Ben, then send again: the bot replies with its fixed acknowledgement.
ann trust add "$ben_id"
printf '%s' 'hello trusted' | ben send --from-session s-ben --to "$ann_id/s-ann-bash-bot" --stdin --json
sleep 2
grep -o '"text":"[^"]*"' ben-watch.jsonl
```

The expected `ben-watch.jsonl` line is `"text":"ack s-ann-bash-bot: message received"`. A trusted message with `$(rm -rf ~)`, backticks or quotes is answered with the same fixed acknowledgement and is not executed. A fourth trusted message within the 10-minute window is held with `turn cap reached`.

Stop the bot with Ctrl-C; the demo relay and its temporary homes are removed when the demo shell exits.

## Check the script

```sh
shellcheck examples/bash-bot/bot.sh
```

The script passes `shellcheck` with no warnings.
