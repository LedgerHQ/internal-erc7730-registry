# Go to production

How to move the Ledger auditor from a minivault to a production Vault. The minivault setup is in [`README.md`](README.md). Test attestations never go in the registry, so everything here is done once, in order.

## 1. Agree the design

Before asking for anything, agree with the auditor and security owners on:

- the two-step rule (Signing Operator, then two operators with physical Ledger devices, 2 of 2),
- who the two operators are,
- that a merged attestation is public, and that a new attestation does not revoke the previous one: retracting one, or answering a key compromise, takes an on-chain EAS revocation (see [Revoke an attestation](#revoke-an-attestation)).

## 2. Ask the Vault team to provision the account

Send them [`manifest.json`](manifest.json) as the spec. Ask for:

1. **A workspace** with one API user, `Signing Operator` (role `OPERATOR`, `viewAll`), and its API key. Ask how the key is delivered. It must not go into git.
2. **An Ethereum account** (`currency: ethereum`, index 0, named `ERC-7730 Auditor`) with a `SIGN_MESSAGE` rule of two steps:
   - Step 1: quorum 1, members `Signing Operator`.
   - Step 2: quorum 2, members the two operators' Ledger devices.

   And a transaction rule with the same two steps, limited to calls to the EAS contract (`0xA1207F3BBa224E2c9c3c6D5aF63D0eb1582Ce587` on Ethereum mainnet), for revocations. The account needs a little ETH for their gas.
3. **The two operators**, each with a physical Ledger device, and their device identities.
4. **The connection details**: gateway URL, workspace name, key ID and account ID, to fill `agora.env`.
5. **Their setup procedure.** Mention the two pitfalls found on the minivault:
   - the first step of the rule must name the creator, or Vault answers `No Rule on this account matches this SIGN_MESSAGE request`,
   - the workspace must use the **WebApp 2** preset, or requests stay in `INITIAL` forever.

## 3. Register the auditor

Once the account exists, take its Ethereum address and open a PR adding:

```
auditors/eip155-1-<address>/profile.json
```

Without it, `--to-registry` and CI (`check-sigs.mjs`) reject the attestations. Get this PR merged before the first real attestation.

## 4. Configure the tools

Put the connection details in a prod `agora.env` and keep it outside the repository. Pass it with `--env`, or set `VAULT_GATEWAY`, `VAULT_WORKSPACE`, `VAULT_KEY_ID`, `VAULT_KEY_SECRET` and `VAULT_ACCOUNT_ID`. Give the API key with `--key`, or set `VAULT_ACCOUNT_SELF_MANAGED_SK`.

Keep prod keys out of your shell history and out of `.minivault/`, which holds test keys only.

## 5. Dry run

Check the attestation without calling Vault. This is safe on prod:

```bash
node tools/auditor-signing/attest.mjs --env <prod agora.env> --dry-run registry/<project>/<descriptor>.json
```

## 6. Review and approve

For each descriptor:

1. Review it with the 5 steps of [`auditors/README.md`](../../auditors/README.md).
2. Print its hash:

   ```bash
   node tools/auditor-signing/attest.mjs --hash registry/<project>/<descriptor>.json
   ```

3. Send the hash and the request ID to the two approvers. Each one recomputes the hash on their own checkout of the reviewed version, and approves in the Vault web UI only if the `data` field matches it exactly.

Run `attest.mjs` to create the requests and wait for both approvals:

```bash
node tools/auditor-signing/attest.mjs --env <prod agora.env> --to-registry registry/<project>/<descriptor>.json
```

## 7. Check and open the PR

Run the check locally before pushing:

```bash
node tools/auditor-signing/check-sigs.mjs
```

Then commit the `registry/<project>/sigs/` files and open the PR. CI runs the same check.

## 8. Update the docs

Once the first real attestation is merged, update the README with the production specifics: gateway, operator setup and the approval steps.

## Revoke an attestation

Issuing a new attestation leaves the previous one valid: its signed UID stays usable. To retract an attestation, or after a key compromise ([`auditors/README.md`](../../auditors/README.md#key-rules)), revoke it on-chain:

1. Take its UID: `sig.uid` in the attestation file.
2. Create a transaction request on the Vault account: a call to `revokeOffchain(bytes32 uid)` on the EAS contract (`multiRevokeOffchain(bytes32[])` for several). Only the attester's address can revoke its own attestations, so it must come from this account.
3. The two operators approve it, as for an attestation.
4. Open a PR that removes the attestation file from `registry/<project>/sigs/`.
