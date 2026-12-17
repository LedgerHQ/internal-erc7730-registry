# Auditor signing with Vault

The Ledger auditor (ADR-030) attests ERC-7730 descriptors like the EF registry's auditors (see [`auditors/README.md`](../../auditors/README.md)): one EAS offchain attestation (ERC-8176) per descriptor, in `registry/<project>/sigs/<descriptor>.eip155-1-<address>.json`. A Vault account signs it once two people approve.

| File | Role |
|---|---|
| `attest.mjs` | Builds the attestations, has Vault sign them, writes the `sigs/` files. |
| `check-sigs.mjs` | Checks the registry's attestations. CI runs it. |
| `setup.sh`, `manifest.json` | Set up a test workspace on a minivault. |

## What do we sign?

We sign an **EIP-712 message** encapsulating an **EAS offchain attestation** (`Attest` struct), whose `data` field holds the hash of the [ERC-7730 descriptor](https://github.com/ethereum/clear-signing-erc7730-registry/blob/master/registry/1inch/calldata-AggregationRouterV3.json).

The signed attestation is stored next to the descriptor, in its project's `sigs/` folder, one file per auditor: for example, Cyfrin's attestation of this descriptor is [`registry/1inch/sigs/calldata-AggregationRouterV3.eip155-1-0x3846c3A30E62075Fa916216b35EF04B8F53931f6.json`](https://github.com/ethereum/clear-signing-erc7730-registry/blob/master/registry/1inch/sigs/calldata-AggregationRouterV3.eip155-1-0x3846c3A30E62075Fa916216b35EF04B8F53931f6.json). Its name is the descriptor's name, then the chain and the address of the signer.

Here is how it is built, from the inside out:

1. **Descriptor hash (`data`)**: We take the ERC-7730 JSON descriptor, merge in the files it `includes` (recursively, with the ERC-7730 merge rules, as ERC-8176 and clearsig do), serialize the result in canonical form (RFC 8785 JCS — sorted keys, no whitespace), and hash it with `keccak256`. This gives a 32-byte digest of the exact descriptor version, included files too: changing a shared file changes the hash of every descriptor that includes it.
2. **EAS `Attest` struct** (defined in [`lib/attestation.mjs`](lib/attestation.mjs)): We wrap that hash with metadata so anyone can interpret and verify the claim:
   - `data`: the 32-byte descriptor hash (the claim itself).
   - `schema`: `0xe023eef1…5c2` (ERC-8176). Tells verifiers that `data` is an ERC-7730 descriptor hash — without it, those 32 bytes could mean anything.
   - `time`: Unix timestamp of when the review was attested.
   - `salt`: random 32 bytes, so the same descriptor can be attested again with a unique UID.
   - `revocable` / `expirationTime`: whether the attestation can be revoked (`true`) and when it expires (`0` = never).
   - `recipient` / `refUID`: unused here (zero address and zero `bytes32`).
   - `version`: EAS offchain format version (`2`).
3. **EIP-712 envelope**: We wrap the `Attest` struct as the `message` of an EIP-712 typed-data payload (`domain`, `types`, `primaryType: "Attest"`, `message`).

```mermaid
flowchart TB
  subgraph EIP712["EIP-712 Envelope"]
    direction TB
    Domain["domain: EAS Attestation v0.26 (chainId 1)"]
    Types["types & primaryType: Attest"]
    subgraph Attest["message: EAS Attest struct"]
      direction TB
      Meta["version, schema (ERC-8176), time, salt, revocable, ..."]
      Data["data: keccak256(canonical ERC-7730 JSON, includes resolved)"]
    end
  end
```

### How EIP-712 computes the signed digest

Vault does not sign the raw JSON. Following EIP-712, it hashes the **domain** and the **message** separately using `hashStruct`, then combines them into a single 32-byte digest:

- **`hashStruct(s) = keccak256(typeHash(s) || encodeData(s))`** turns any typed struct into a 32-byte hash:
  - `typeHash(s)` is `keccak256` of the struct signature string (e.g. `Attest(uint16 version,bytes32 schema,address recipient,uint64 time,uint64 expirationTime,bool revocable,bytes32 refUID,bytes data,bytes32 salt)`). Hashing the field names and types commits to the structure, not just the values.
  - `encodeData(s)` encodes each field as a 32-byte word: fixed-size types (`uint16`, `uint64`, `bool`, `address`, `bytes32`) are padded to 32 bytes; dynamic `bytes` (like `data`) are replaced by `keccak256(value)`; nested structs are hashed with `hashStruct`.
- **`domainSeparator = hashStruct(EIP712Domain)`** hashes only the domain (`name`, `version`, `chainId`, `verifyingContract`). It is constant for all attestations on Ethereum mainnet EAS and prevents signatures from being replayed on another chain or app.
- **`messageHash = hashStruct(Attest)`** hashes the `Attest` struct and changes with every descriptor.

```mermaid
flowchart LR
  Domain["EIP712Domain<br/>(EAS mainnet)"] -->|"hashStruct"| DS["domainSeparator<br/>(32 bytes, constant)"]
  Msg["Attest struct<br/>(with descriptor hash)"] -->|"hashStruct"| MH["messageHash<br/>(32 bytes, per descriptor)"]
  DS --> Final["digest = keccak256(0x1901 || domainSeparator || messageHash)"]
  MH --> Final
  Final --> Sig["Signed by Vault HSM<br/>→ { v, r, s }"]
```

### Example: the request Vault receives

For `registry/lido/calldata-stETH.json`, `attest.mjs` calls the revault tRPC procedure `requests.create` with this input:

```json
{
  "request": {
    "type": "SIGN_MESSAGE",
    "data": {
      "accountId": "<VAULT_ACCOUNT_ID>",
      "message": {
        "type": "EIP712",
        "data": {
          "types": {
            "EIP712Domain": [
              { "name": "name", "type": "string" },
              { "name": "version", "type": "string" },
              { "name": "chainId", "type": "uint256" },
              { "name": "verifyingContract", "type": "address" }
            ],
            "Attest": [
              { "name": "version", "type": "uint16" },
              { "name": "schema", "type": "bytes32" },
              { "name": "recipient", "type": "address" },
              { "name": "time", "type": "uint64" },
              { "name": "expirationTime", "type": "uint64" },
              { "name": "revocable", "type": "bool" },
              { "name": "refUID", "type": "bytes32" },
              { "name": "data", "type": "bytes" },
              { "name": "salt", "type": "bytes32" }
            ]
          },
          "primaryType": "Attest",
          "domain": {
            "name": "EAS Attestation",
            "version": "0.26",
            "chainId": "1",
            "verifyingContract": "0xA1207F3BBa224E2c9c3c6D5aF63D0eb1582Ce587"
          },
          "message": {
            "version": 2,
            "schema": "0xe023eef113c1670774801c34b377fdf612dd8a4d2fa92fe382e15bd91fafb5c2",
            "recipient": "0x0000000000000000000000000000000000000000",
            "time": "1797520053",
            "expirationTime": "0",
            "revocable": true,
            "refUID": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "data": "0x00a23d24e410f0cbf3836058db29177d7d249a5f3deedbb518dacbb841f73de9",
            "salt": "0x983454d299d752058c7c7589e8e06f64b8543577d628ff8f3fbcb9032651afbc"
          }
        }
      }
    },
    "note": {
      "title": "ERC-7730 attestation of calldata-stETH.json",
      "content": "EAS attestation (ERC-8176) of registry/lido/calldata-stETH.json, descriptor hash 0x00a23d24e410f0cbf3836058db29177d7d249a5f3deedbb518dacbb841f73de9. Approve only after reviewing this exact version of the descriptor."
    }
  },
  "waitForChallenges": false
}
```

- `data.message.data` is the EIP-712 data, as `eth_signTypedData_v4` takes it. Only `message.time`, `message.salt` and `message.data` change from one attestation to the next; the domain and the types are always these.
- Vault signs its digest, `0x425015a976a5797b562c49c59178e8b2cefd71c9158ae2a6d9bf9cd18611ce0a` here, and returns `{ v, r, s }`.
- The attestation's UID, which names it in EAS, is `0x3f165ea93769b922397df6770817182a721e492cf999030be253b951c195e9d4`.
- The `note` is for the approvers only. Vault does not sign it.

`node tools/auditor-signing/attest.mjs --dry-run <descriptor.json>` prints the EIP-712 data of any descriptor, with a fresh `time` and `salt`.

### Batch: what we would need from Vault

Not available today: this is the Vault feature we would like. Each descriptor needs its own signature, over its own `Attest` message in the EAS domain: that is what makes it an EAS attestation (ERC-8176) that the EF registry and wallets can verify. So a single signature over an array of attestations would not do. What we would need is one `SIGN_MESSAGE` request carrying several EIP-712 messages, approved once by the quorum, with Vault signing each of them as it signs a single one today.

A request for two descriptors could look like this (`types` and `domain` are the ones of the example above, the same for every message):

```jsonc
{
  "request": {
    "type": "SIGN_MESSAGE",
    "data": {
      "accountId": "<VAULT_ACCOUNT_ID>",
      "messages": [
        {
          "type": "EIP712",
          "data": {
            "types": { "EIP712Domain": [ … ], "Attest": [ … ] },
            "primaryType": "Attest",
            "domain": { "name": "EAS Attestation", "version": "0.26", "chainId": "1", "verifyingContract": "0xA1207F3BBa224E2c9c3c6D5aF63D0eb1582Ce587" },
            "message": {
              "version": 2,
              "schema": "0xe023eef113c1670774801c34b377fdf612dd8a4d2fa92fe382e15bd91fafb5c2",
              "recipient": "0x0000000000000000000000000000000000000000",
              "time": "1797520053",
              "expirationTime": "0",
              "revocable": true,
              "refUID": "0x0000000000000000000000000000000000000000000000000000000000000000",
              "data": "0x00a23d24e410f0cbf3836058db29177d7d249a5f3deedbb518dacbb841f73de9",
              "salt": "0x983454d299d752058c7c7589e8e06f64b8543577d628ff8f3fbcb9032651afbc"
            }
          }
        },
        {
          "type": "EIP712",
          "data": {
            "types": { "EIP712Domain": [ … ], "Attest": [ … ] },
            "primaryType": "Attest",
            "domain": { "name": "EAS Attestation", "version": "0.26", "chainId": "1", "verifyingContract": "0xA1207F3BBa224E2c9c3c6D5aF63D0eb1582Ce587" },
            "message": {
              "version": 2,
              "schema": "0xe023eef113c1670774801c34b377fdf612dd8a4d2fa92fe382e15bd91fafb5c2",
              "recipient": "0x0000000000000000000000000000000000000000",
              "time": "1797520053",
              "expirationTime": "0",
              "revocable": true,
              "refUID": "0x0000000000000000000000000000000000000000000000000000000000000000",
              "data": "0x7f5ed06a328954d42720569dbaf7c20d8e618a0432f47785a2088adf4d7bca6e",
              "salt": "0x841b4c83257f611e0cb49ba3e640936eea69ca35a316a984dcaa8a7949f0ab0a"
            }
          }
        }
      ]
    },
    "note": {
      "title": "ERC-7730 attestations of 2 descriptors",
      "content": "EAS attestations (ERC-8176) of registry/lido/calldata-stETH.json (0x00a23d24…73de9) and registry/ens/calldata-PublicResolver.json (0x7f5ed06a…bca6e). Approve only after reviewing these exact versions."
    }
  }
}
```

What we would expect from Vault:

- **One approval for the whole request.** Each approver reviews the list once, in the web UI and on their device, and approves or rejects all of it. The approvers must see each message's `data` field (the descriptor hash): it is what they compare with the hash they recompute.
- **One signature per message, in the request's order.** Each is the signature that a `SIGN_MESSAGE` request of that message alone gives today (`eth_signTypedData_v4`), from the same account.
- **The usual governance.** The account's `SIGN_MESSAGE` rule applies to the batch as it does to one message.
- **A size limit we can plan for.** A few dozen messages per request would cover a registry update (the EF pull request of the Ledger descriptors holds 141).

The messages differ only in `time`, `salt` and `data`. If it is easier for Vault, the request could carry `types`, `domain` and `primaryType` once, with a list of `message` values.

## Which keys are involved?

Two different keys participate in the flow:

### 1. The auditor signing key (signs the attestation)

- **What it is:** An Ethereum (`secp256k1`) private key belonging to the Vault account (`VAULT_ACCOUNT_ID`). Its Ethereum address is the `signer` recorded in `sigs/` and registered in `auditors/`.
- **Where it lives:** Inside the **Vault HSM**. It never leaves Vault — neither `attest.mjs` nor the human approvers ever see or hold it. Vault only uses it to sign once the 2-of-2 human approval quorum is met. *(On a minivault, the HSM is emulated from a local salt in `.minivault/`, which is why minivault keys are not secret.)*

### 2. The Signing Operator key (creates the request)

- **What it is:** A P-256 PEM private key (`agora-operator.pem` or `VAULT_ACCOUNT_SELF_MANAGED_SK`) belonging to the `Signing Operator` API user.
- **Where it lives:** On the requester's machine (or CI/operator environment).
- **What it can do:** Only create the `SIGN_MESSAGE` request and approve **Step 1** (the creation step) via an ES256 JWS challenge. It is not in Step 2, so **it cannot get anything signed on its own**.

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

The web UI does not show the descriptor. It shows the EAS attestation, whose only link to the descriptor is the `data` field: the descriptor hash, keccak256 of the RFC 8785 canonical JSON with its includes resolved. The note that names the descriptor is written by the requester, and Vault does not check it against what it signs. So the review happens before (the 5 steps of [`auditors/README.md`](../../auditors/README.md)), and the approval only confirms the reviewed version. Each approver, on their own machine:

1. Checks out the version of the registry that they reviewed.
2. Recomputes the hash:

   ```bash
   node tools/auditor-signing/attest.mjs --hash registry/<project>/<descriptor>.json
   # 0x00a2…3de9  registry/<project>/<descriptor>.json
   ```

   `clearsig descriptor-hash registry/<project>/<descriptor>.json` gives the same hash with the EF auditors' tool, independently of this code.
3. Opens the request in the web UI, and approves only if its `data` field is this exact hash, in full, and the rest is the EAS attestation: domain `EAS Attestation` 0.26 on chain 1, primary type `Attest`, schema `0xe023eef1…5c2` (ERC-8176). Otherwise, rejects it.

The configuration is the `agora.env` that `setup.sh` writes (`--env`, or the workspace of `.minivault/.env` by default). `--dry-run` prints the attestations without Vault. `--help` lists the options.

There is no batch mode. Signing many digests in one request needs a `RAW_SIGNING` account, and Vault lets only API users approve its rules (`Gov rule 0: User … is not an API`), so no device would approve. [Batch: what we would need from Vault](#batch-what-we-would-need-from-vault) describes the feature that would allow it.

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
