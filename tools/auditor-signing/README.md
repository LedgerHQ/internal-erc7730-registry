# Minivault setup for the ERC-7730 auditor signature

`setup.sh` prepares a workspace on a minivault, a test instance of Vault v2, to try the signature of the Ledger ERC-7730 auditor (ADR-030). Vault signs an EIP-712 message once two people approve it.

It onboards the workspace with emulated devices, and creates the users and the account of [`manifest.json`](manifest.json). It then writes the configuration of [Agora](https://github.com/Ledger-Donjon/ledger-agora), the Donjon CLI that creates EIP-712 requests, and prints the links that log you in to the web UI. The script comes from LedgerHQ/crypto-assets-service#1711; only the manifest and the printed commands differ.

## What the workspace contains

| Who or what | Kind | Role |
|---|---|---|
| Devices 4, 5 and 6 | Emulated devices, derived from the salt | Master admins. The bake logs in with 4 and 5. |
| Devices 10 and 11 | Emulated devices, PSD operators | The two approvers. Each approves `SIGN_MESSAGE` requests from the web UI. |
| Signing Operator | API user with the `OPERATOR` role, key on your machine | Creates the requests with `agora request`. It is not a member of the rule, so it cannot approve. |
| ERC-7730 Auditor | Ethereum account, index 0 | Its `SIGN_MESSAGE` rule needs 2 approvals, from devices 10 and 11. |

On a minivault, "device 10" is a software Ledger device that stands for one human operator. In production, each auditor approves with their own device.

## Prerequisites

- **A minivault**, created from [vault-remote](https://remote.minivault.ledger-stg.com/). Its URL is `https://<name>.minivault.ledger-stg.com`.
- **The revault CLI**: `mise use -g npm:@ledgerhq/revault-cli@latest`.
- **openssl, jq and xxd.**
- **The `agora` binary** in your `PATH`, built with [Bun](https://bun.sh) from [Agora](https://github.com/Ledger-Donjon/ledger-agora) (`bun install && bun run compile`). Without it, the account ID stays a placeholder and the script exits with 1 after the login links.

## Usage

```bash
tools/auditor-signing/setup.sh <workspace> [--minivault <name or URL>]
```

The script keeps its runs in `.minivault/` at the root of the checkout (or in `MINIVAULT_STATE_DIR`), which git ignores and only you can read. Each workspace keeps its salt, the API key, the Agora configuration and the bake logs in `.minivault/<minivault host>/<workspace>/`. The first run writes the minivault and the workspace to `.minivault/.env`, so a run without arguments sets up the same workspace again. Running it again is safe: it resumes an onboarding that stopped and keeps the salt and the key.

## Sign a message

```bash
state=.minivault/<minivault host>/<workspace>
(set -a && . "$state/agora.env" && agora request --field note="test" --field digest=0x$(openssl rand -hex 32))
```

Open the device 10 link that the script prints, approve the request, then do the same with the device 11 link. Once both approve, Vault signs:

```bash
(set -a && . "$state/agora.env" && agora get --id <REQUEST_ID>)
```

## When something goes wrong

- **The bake waits forever on "Waiting for inflight request to be processed".** Every request stays in state `INITIAL`, and its `inflight.retryAfter` never moves. The minivault worker that runs the request steps is not processing, which needs a fix on the minivault side. The stuck requests then block the creation of the same users, so bake a new workspace once it is fixed.
- **"being created by another pending request".** A stopped bake left a user creation pending. The script runs `revault request rejectAll` and bakes again. This only works for requests in `PENDING_APPROVAL`.
- **No credentials for Signing Operator.** The CLI prints them once, when it creates the API user. Log in as device 4, refresh them in the users page, and write them in `agora.env`.

See the README of LedgerHQ/crypto-assets-service#1711 for the other cases.
