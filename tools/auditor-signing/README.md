# Auditor signing with Vault

Tools for the Ledger auditor (ADR-030): a Vault account attests ERC-7730 descriptors once two people approve, in the format of the EF registry's auditors (see [`auditors/README.md`](../../auditors/README.md)).

| File | Role |
|---|---|
| `attest.mjs` | Builds the EAS attestation (ERC-8176) of descriptors, has Vault sign it, and writes the `sigs/` files. |
| `check-sigs.mjs` | Checks the attestations of the registry. CI runs it on every pull request that touches the registry. |
| `setup.sh`, `manifest.json` | Set up a test workspace on a minivault, a test instance of Vault v2. |

## Attest descriptors

```bash
node tools/auditor-signing/attest.mjs registry/<project>/<descriptor>.json [...]
```

For each descriptor, the tool:

1. computes its ERC-8176 hash: keccak256 of the descriptor in RFC 8785 (JCS) form, not of the file bytes;
2. builds the EAS offchain attestation: schema `0xe023…b5c2`, the hash as data, the EAS domain of Ethereum mainnet, a random salt;
3. creates a Vault `SIGN_MESSAGE` request of this EIP-712 data, with a note that names the descriptor and its hash;
4. waits for the quorum to approve it in the web UI (60 minutes by default, `--timeout`);
5. checks that the signature recovers to the address of the Vault account, and writes `<descriptor dir>/sigs/<descriptor>.eip155-1-<address>.json`, in the format of the registry's existing attestations.

`--dry-run` prints the EIP-712 data and the UID without Vault. The Vault configuration comes from the `agora.env` that `setup.sh` writes, the one of `.minivault/.env` by default, or from `--env`; `VAULT_*` environment variables win.

Approvers review in the web UI the domain (`EAS Attestation`, chain 1, contract `0xA120…E587`) and the message: `data` must be the hash that the request note gives, of the descriptor version that they reviewed.

## Test attestations stay out of the registry

A minivault key is not secret: its emulated devices derive from a salt on your machine. Three guards keep its attestations out of the registry:

- `attest.mjs` writes them in `.minivault/<host>/<workspace>/attestations/`, a mirror of the registry tree that git ignores. It refuses `--to-registry` for a minivault, and an `--out` in the repository outside `.minivault/`.
- `--to-registry`, for a production Vault, refuses a signer without a profile in `auditors/`.
- `check-sigs.mjs` fails any attestation whose signer has no profile `auditors/eip155-1-<address>/profile.json`. Test keys never get a profile, so a test attestation committed by mistake fails CI. It also fails an attestation of another version of its descriptor, a wrong UID, and a signature that does not recover to the signer.

The Ledger profile comes with the production Vault account, in its own pull request.

## Minivault setup

`setup.sh` onboards a workspace with emulated devices, and creates the users and the account of [`manifest.json`](manifest.json). It then writes the configuration of [Agora](https://github.com/Ledger-Donjon/ledger-agora), which `attest.mjs` reads too, and prints the links that log you in to the web UI. It comes from LedgerHQ/crypto-assets-service#1711; only the manifest and the printed commands differ.

| Who or what | Kind | Role |
|---|---|---|
| Devices 4, 5 and 6 | Emulated devices, derived from the salt | Master admins. The bake logs in with 4 and 5. |
| Devices 10 and 11 | Emulated devices, PSD operators | The two approvers. Each approves `SIGN_MESSAGE` requests from the web UI. |
| Signing Operator | API user with the `OPERATOR` role, key on your machine | Creates the requests (`attest.mjs`, Agora). It is not a member of the rule, so it cannot approve. |
| ERC-7730 Auditor | Ethereum account, index 0 | Its `SIGN_MESSAGE` rule needs 2 approvals, from devices 10 and 11. |

On a minivault, "device 10" is a software Ledger device that stands for one human operator. In production, each auditor approves with their own device.

### Prerequisites

- **A minivault**, created from [vault-remote](https://remote.minivault.ledger-stg.com/). Its URL is `https://<name>.minivault.ledger-stg.com`.
- **The revault CLI**: `mise use -g npm:@ledgerhq/revault-cli@latest`.
- **openssl, jq and xxd.**
- **The `agora` binary** in your `PATH`, built with [Bun](https://bun.sh) from [Agora](https://github.com/Ledger-Donjon/ledger-agora) (`bun install && bun run compile`). The script uses it to look up the account ID; without it, the ID stays a placeholder and the script exits with 1 after the login links.
- **Node and `npm ci`** at the root of the repository, for `attest.mjs`.

### Usage

```bash
tools/auditor-signing/setup.sh <workspace> [--minivault <name or URL>]
```

The script keeps its runs in `.minivault/` at the root of the checkout (or in `MINIVAULT_STATE_DIR`), which git ignores and only you can read. Each workspace keeps its salt, the API key, the Agora configuration, the bake logs and its attestations in `.minivault/<minivault host>/<workspace>/`. The first run writes the minivault and the workspace to `.minivault/.env`, so a run without arguments, and `attest.mjs`, use the same workspace again. Running it again is safe: it resumes an onboarding that stopped and keeps the salt and the key.

### When something goes wrong

- **The bake waits forever on "Waiting for inflight request to be processed".** Every request stays in state `INITIAL`, and its `inflight.retryAfter` never moves. The minivault worker that runs the request steps is not processing, which needs a fix on the minivault side. The stuck requests then block the creation of the same users, so bake a new workspace once it is fixed.
- **"being created by another pending request".** A stopped bake left a user creation pending. The script runs `revault request rejectAll` and bakes again. This only works for requests in `PENDING_APPROVAL`.
- **No credentials for Signing Operator.** The CLI prints them once, when it creates the API user. Log in as device 4, refresh them in the users page, and write them in `agora.env`.
- **"the Vault signature does not recover to …".** Vault signed another digest than the standard EIP-712 one of the attestation. `attest.mjs` writes nothing then; the request and its signed message stay in Vault.

## Tests

```bash
node --test tools/auditor-signing/test/
```

The fixtures are an EF registry descriptor and its attestation by Cyfrin: the tests check that the hash, the UID, the signer and the file format match it.
