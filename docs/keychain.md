# Keep your keys in the OS keychain

Peer2Peer stores device keys, and the identity key on a key-holding device, in `P2P_HOME/cli/keys.json` by default. The files are private to your OS account, but other programs running as you can read them. You can move those keys into your operating system's keychain instead:

- macOS: Keychain
- Windows: Credential Manager
- Linux: the Secret Service keyring, usually GNOME Keyring or KWallet, using libsecret's `secret-tool`

The keychain encrypts its items at rest with your login and keeps these keys out of `keys.json` and ordinary copies of `P2P_HOME`. This is useful if you want to reduce the chance of keys being copied along with files or backups. It is not a boundary from other programs running as your account: **any program running as you, including a sandboxed AI agent, can ask the keychain to read the keys or delete the item.** An agent sandbox that blocks access to `P2P_HOME` does not automatically block access to the keychain.

The keychain move covers device signing and agreement keys, and the identity key when this device holds it. It does not move every local secret: the person token, message history key and archived identities remain in `P2P_HOME`. Moving keys also overwrites the old `keys.json` bytes on a best-effort basis; an SSD, filesystem snapshot or older backup may still contain a previous copy.

## Is this right for you?

Moving the keys to the keychain trades sandbox coverage for at-rest encryption. With the keychain backend, your agent sandbox still keeps an agent away from the person token, `config.json` and the CLI's state, but not from the keys. If your sandbox already denies `P2P_HOME`, moving the keys makes them easier for an agent running as you to reach. What you get in exchange is encryption at rest and keys left out of backups and copies of the folder. If keeping agents away from the keys matters more to you, keep the default files backend and rely on the sandbox.

## Before you switch: save your backup phrase

Do this first, on a key-holding device, in your own terminal:

```sh
p2p backup show
```

The command displays your 24-word identity backup phrase; it does not save it for you. Store the words somewhere offline that you control, such as a password manager or paper. Never paste the phrase into an AI agent, chat or pipe.

This matters because an agent running as you can delete a keychain item. If this is the only device holding your identity key, deleting its item can destroy the only local copy of that key; your backup phrase is then the way to restore the identity. If `backup show` says this device is not a key holder, use a key-holding device to save the phrase.

## Check where the keys are

Run:

```sh
p2p keys backend
```

It reports where this device's keys are stored, whether they can be read, and where new keys will go. Files in `P2P_HOME` are the default.

## Move the keys to the keychain

After you have saved the backup phrase, run this yourself from a terminal outside your AI agent's session:

```sh
p2p keys backend keychain
```

Peer2Peer stores the keys in the OS keychain and reads them back to verify them before removing the secrets from `keys.json`. The file keeps the public identity/device information and a reference to the keychain item. If a move is interrupted, run the command again to finish it. On Windows, each command takes about a second longer, because the Credential Manager is reached through PowerShell (tracked in [#113: Keychain on Windows: each call takes 1-2 s](https://github.com/ix-infrastructure/Peer2Peer/issues/113)).

Only the human user should switch backends. Peer2Peer treats `p2p keys backend keychain` and `p2p keys backend file` as person-only commands and refuses them from inside a recognized AI agent session. This guard is not a security boundary against all programs running as your account, and an OS sandbox that denies `P2P_HOME` does not protect keys in the keychain: the sandbox does not block the keychain, so a sandboxed agent can still ask for them. If you rely on the sandbox to keep agents away from your keys, keep them in files.

## Check the result with `p2p doctor`

Run:

```sh
p2p doctor
```

Among its other checks, the doctor reports **key storage**: the current location and whether the keys are readable. A healthy keychain should be reported as readable. If the keychain is locked, unlock it through your operating system, then rerun `p2p doctor` and the command you needed. Peer2Peer fails closed: it will not silently make a new identity or new keys when the keychain cannot be read.

On Linux, if the doctor or `p2p keys backend` says `secret-tool` is missing, install the libsecret tools package for your distribution (commonly `libsecret-tools` on Debian or Ubuntu, and `libsecret` on Fedora or Arch). Make sure your GNOME Keyring or KWallet Secret Service is running and unlocked in the same login session, then rerun the command. Do not switch to files until the keychain is readable; Peer2Peer must be able to retrieve and verify the keys before it can move them back.

## Move the keys back to files

To return this device's keys to `P2P_HOME/cli/keys.json`, first make sure the keychain is unlocked and available, then run this yourself:

```sh
p2p keys backend file
```

Peer2Peer writes and verifies the file before deleting the keychain item. Check the result with `p2p keys backend`. For the full security details and limitations, see [Keys in the OS keychain in the threat model](security/threat-model.md#keys-in-the-os-keychain).
