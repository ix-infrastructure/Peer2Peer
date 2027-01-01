# Python bot example

A single-file Peer2Peer bot that uses the `p2p` CLI's JSON interface (Path 1 in [docs/clients.md](../../docs/clients.md)). It uses only the Python standard library and needs Python 3.10 or newer.

The bot joins with its own session, reads `p2p watch --jsonl`, and answers messages from the user's own devices or from trusted senders. It logs every other message as held and does not answer it.

## Run it

Install `p2p` on your `PATH`, or pass its path with `--p2p` (or `P2P_BIN`). Pick a session id and share it with a circle or with the people who may message the bot:

```sh
# share the session with one or more people (repeat --add)
python3 examples/python-bot/bot.py --sid s-bot --add p2p:<userId>

# or share it with a circle you are in
python3 examples/python-bot/bot.py --sid s-bot --circle c_<circleId>
```

The bot:

1. Runs `p2p session roster <sid> --add <user>` or `--circle <cid>`, then posts an idle status with `p2p status --session <sid> --state idle --json`.
2. Runs `p2p watch --session <sid> --jsonl` and reads the event stream line by line. It handles `p2p.message` events and ignores the rest.
3. Follows the hold rule. It replies only when `from.self` is true or `p2p trust check <userId> --json` returns `{"trusted": true}`. A failed check, a missing sender field, or an untrusted sender is logged as held and never answered.
4. Treats peer text as inert data. Commands run with an argument list and never through a shell; peer text is never put in an argument. It is only logged inside an escaped `<peer-message from="p2p:<address>">` frame and replies are fixed text written to `p2p send`'s stdin.
5. Replies with `p2p send --from-session <sid> --to <target> --stdin --json`. The target is the sender's `userId` unless the event belongs to the sender's own session, in which case it uses `<userId>/<sid>`; a reply to one of your own sessions uses the recorded session ref.
6. Caps turns at 3 replies per sender per 10 minutes (`--turn-cap`, `--turn-window`) so two bots cannot loop. Messages over the cap are logged as held.

Other options: `--sid` (or `P2P_BOT_SID`) sets the session id, `--circle` (or `P2P_BOT_CIRCLE`) sets the circle, and `--p2p` (or `P2P_BIN`) sets the CLI path. Run with `--help` for the full list.

## Trust a sender

The bot never changes trust. The person adds or removes trust at their own terminal. Use a full userId or `name@fingerprint`, never a bare name:

```sh
p2p trust add p2p:<their-userId>
# or: p2p trust add ann@k7f2-...
```

Before that, messages from that sender are held. After it, the next message is answered. Remove trust with `p2p trust remove p2p:<their-userId>`. Own devices (`from.self: true`) are always allowed.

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
  python3 examples/python-bot/bot.py --sid s-ann-bot --add "$ben_id" \
  --p2p "$DEMO_ROOT/mods/claude/peer2peer/bin/p2p.mjs" &
sleep 2

# Ben can receive replies on session s-ben.
ben status --session s-ben --state idle --json >/dev/null
ben watch --session s-ben --jsonl > ben-watch.jsonl &

# Untrusted: the bot logs "held message ... sender is not trusted" and does not reply.
printf '%s' 'hello from ben' | ben send --from-session s-ben --to "$ann_id/s-ann-bot" --stdin --json

# Trust Ben, then send again: the bot replies with its fixed acknowledgement.
ann trust add "$ben_id"
printf '%s' 'hello trusted' | ben send --from-session s-ben --to "$ann_id/s-ann-bot" --stdin --json
sleep 2
grep -o '"text":"[^"]*"' ben-watch.jsonl
```

The expected `ben-watch.jsonl` line is `"text":"ack s-ann-bot: message received"`. A message such as `$(rm -rf ~) \`id\` "quotes"` is logged as framed data and answered with the same fixed acknowledgement when the sender is trusted; it is never run as a command.

Stop the bot with Ctrl-C; the demo relay and temporary homes are removed when the demo shell exits.
