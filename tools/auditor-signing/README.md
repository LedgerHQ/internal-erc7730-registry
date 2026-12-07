# Auditor signing with Vault

The Ledger auditor (ADR-030) attests ERC-7730 descriptors like the EF registry's auditors (see [`auditors/README.md`](../../auditors/README.md)): one EAS offchain attestation (ERC-8176) per descriptor, in `registry/<project>/sigs/<descriptor>.eip155-1-<address>.json`. A Vault account signs it once two people approve.

| File | Role |
|---|---|
| `attest.mjs` | Builds the attestations, has Vault sign them, writes the `sigs/` files. |
| `check-sigs.mjs` | Checks the registry's attestations. CI runs it. |
| `setup.sh`, `manifest.json` | Set up a test workspace on a minivault. |

## Who does what

The account's `SIGN_MESSAGE` rule has two steps:

1. **Signing Operator**, an API user, quorum 1. In Vault, the first step of a rule names who may create the request: without it, Vault answers `No Rule on this account matches this SIGN_MESSAGE request`. `attest.mjs` creates each request and approves this step with the API user's key, as `agora approve` does.
2. **Two operators**, each with a Ledger device (10 and 11 on a minivault), quorum 2. They approve in the Vault web UI, and Vault signs after both. The API user is not a member of this step, so it cannot sign alone.

## Attest

```bash
npm ci
node tools/auditor-signing/attest.mjs registry/<project>/<descriptor>.json [...]
```

It creates one `SIGN_MESSAGE` request per descriptor on `VAULT_ACCOUNT_ID`, and approves its creation step with the API user's key (`--key`, else `VAULT_ACCOUNT_SELF_MANAGED_SK`, else the `agora-operator.pem` next to `agora.env`). In the web UI, the approvers see the attestation: the EAS domain, the descriptor hash, and a note naming the descriptor. Once both approve, `attest.mjs` checks that the signature recovers to the account's address and writes the file.

For each request, it prints the request ID and the descriptor hash. The requester sends both to the approvers.

### Approving

The web UI does not show the descriptor. It shows the EAS attestation, whose only link to the descriptor is the `data` field: the descriptor hash, keccak256 of the RFC 8785 canonical JSON. The note that names the descriptor is written by the requester, and Vault does not check it against what it signs. So the review happens before (the 5 steps of [`auditors/README.md`](../../auditors/README.md)), and the approval only confirms the reviewed version. Each approver, on their own machine:

1. Checks out the version of the registry that they reviewed.
2. Recomputes the hash:

   ```bash
   node tools/auditor-signing/attest.mjs --hash registry/<project>/<descriptor>.json
   # 0x00a2…3de9  registry/<project>/<descriptor>.json
   ```

   `clearsig descriptor-hash registry/<project>/<descriptor>.json` gives the same hash with the EF auditors' tool, independently of this code.
3. Opens the request in the web UI, and approves only if its `data` field is this exact hash, in full, and the rest is the EAS attestation: domain `EAS Attestation` 0.26 on chain 1, primary type `Attest`, schema `0xe023eef1…5c2` (ERC-8176). Otherwise, rejects it.

The configuration is the `agora.env` that `setup.sh` writes (`--env`, or the workspace of `.minivault/.env` by default). `--dry-run` prints the attestations without Vault. `--help` lists the options.

There is no batch mode. Signing many digests in one request needs a `RAW_SIGNING` account, and Vault lets only API users approve its rules (`Gov rule 0: User … is not an API`), so no device would approve.

## Test attestations stay out of the registry

A minivault key is not secret: its devices derive from a salt on your machine. So:

- `attest.mjs` writes minivault attestations in `.minivault/<host>/<workspace>/attestations/`, which git ignores. It refuses `--to-registry`, or an `--out` in the repository, for a minivault.
- `--to-registry` refuses a signer without a profile in `auditors/`.
- `check-sigs.mjs` fails an attestation whose signer has no `auditors/eip155-1-<address>/profile.json`. Test keys never get a profile, so a test attestation committed by mistake fails CI. It also fails a stale attestation, a wrong UID or a signature that does not recover to its signer.

The Ledger profile comes with the production Vault account, in its own pull request.

## Minivault setup

Create the minivault from [vault-remote](https://remote.minivault.ledger-stg.com/) with the **WebApp 2** preset: the setup does not work on a minivault created with another preset. Its URL is `https://<name>.minivault.ledger-stg.com`, and `<name>` is what `--minivault` takes.

```bash
tools/auditor-signing/setup.sh <workspace> [--minivault <name or URL>]
```

It onboards the workspace with emulated devices, creates the users and the account of `manifest.json` (created by Signing Operator, approved 2 of 2 by devices 10 and 11), writes `agora.env` and prints the web UI login links. It needs the revault CLI (`mise use -g npm:@ledgerhq/revault-cli@latest`), openssl, jq, xxd, and the [Agora](https://github.com/Ledger-Donjon/ledger-agora) binary to look up the account ID. Each workspace keeps its salt, keys, configuration and logs in `.minivault/<host>/<workspace>/`. It comes from LedgerHQ/crypto-assets-service#1711.

If the bake waits forever on "Waiting for inflight request to be processed", with the requests stuck in `INITIAL`, the minivault was created with another preset: create a new one with WebApp 2.

## Tests

```bash
node --test tools/auditor-signing/test/auditor-signing.test.mjs
```

They check the hash, the UID, the signer and the file format against an attestation by Cyfrin from the EF registry.
