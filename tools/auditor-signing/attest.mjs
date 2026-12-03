#!/usr/bin/env node
// Attest ERC-7730 descriptors with a Vault account: see README.md.

import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { toHex } from "viem";
import {
  EAS_DOMAIN,
  attestMessage,
  attestationDigest,
  attestationFile,
  descriptorHash,
  formatAttestationFile,
  offchainUid,
  typedDataToSign,
} from "./lib/attestation.mjs";
import { profilePath } from "./lib/check.mjs";
import {
  attestationPath,
  defaultEnvFile,
  defaultOutRoot,
  isMinivault,
  loadVaultConfig,
  registryDescriptor,
} from "./lib/config.mjs";
import { END_STATES, ethSignatureFromVault, makeVaultClient } from "./lib/vault.mjs";

const USAGE = `Usage: node tools/auditor-signing/attest.mjs [options] <descriptor.json>...

Creates one Vault SIGN_MESSAGE request per descriptor, with its EAS attestation (ERC-8176). Once
the quorum approves a request, it checks the signature and writes the attestation file.

Options:
  --env <file>      agora.env of the Vault workspace. Default: the workspace of .minivault/.env.
                    VAULT_* environment variables win over the file.
  --out <dir>       Root of the written sigs/ tree. Default: .minivault/<host>/<workspace>/attestations,
                    which git ignores.
  --to-registry     Write next to the descriptors, in registry/<project>/sigs/. Refused for a
                    minivault, and for a signer without a profile in auditors/.
  --timeout <min>   How long to wait for the approvals. Default: 60.
  --dry-run         Print the EIP-712 data and the UID of each attestation, without Vault.
  -h, --help        Show this help.`;

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const POLL_MS = 10_000;

const { values: opts, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    env: { type: "string" },
    out: { type: "string" },
    "to-registry": { type: "boolean", default: false },
    timeout: { type: "string", default: "60" },
    "dry-run": { type: "boolean", default: false },
    help: { type: "boolean", short: "h", default: false },
  },
});
if (opts.help || positionals.length === 0) {
  console.log(USAGE);
  process.exit(opts.help ? 0 : 2);
}

const fail = (message) => {
  console.error(`Error: ${message}`);
  process.exit(1);
};
const isInside = (dir, parent) => {
  const rel = path.relative(parent, dir);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
};

let jobs;
try {
  const time = Math.floor(Date.now() / 1000);
  jobs = positionals.map((file) => {
    const descriptor = registryDescriptor(repoRoot, file);
    const hash = descriptorHash(fs.readFileSync(path.join(repoRoot, descriptor), "utf8"));
    const message = attestMessage({ hash, time, salt: toHex(randomBytes(32)) });
    return { descriptor, hash, message, uid: offchainUid(message) };
  });
} catch (error) {
  fail(error.message);
}

if (opts["dry-run"]) {
  for (const { descriptor, hash, uid, message } of jobs) {
    console.log(JSON.stringify({ descriptor, descriptorHash: hash, uid, typedData: typedDataToSign(message) }, null, 2));
  }
  process.exit(0);
}

let config;
try {
  config = loadVaultConfig(opts.env ?? defaultEnvFile(repoRoot));
} catch (error) {
  fail(error.message);
}
const testVault = isMinivault(config.VAULT_GATEWAY);
if (opts["to-registry"] && opts.out) fail("give --to-registry or --out, not both");
if (opts["to-registry"] && testVault) {
  fail(`${config.VAULT_GATEWAY} is a minivault: its attestations never go in the registry`);
}
const outRoot = opts["to-registry"]
  ? repoRoot
  : path.resolve(opts.out ?? defaultOutRoot(repoRoot, config.VAULT_GATEWAY, config.VAULT_WORKSPACE));
if (testVault && isInside(outRoot, repoRoot) && !isInside(outRoot, path.join(repoRoot, ".minivault"))) {
  fail(`a minivault writes its attestations in .minivault/ or outside the repository, not in ${outRoot}`);
}
const timeoutMs = Number(opts.timeout) * 60_000;
if (!(timeoutMs > 0)) fail("--timeout takes a number of minutes");

const vault = makeVaultClient({
  gateway: config.VAULT_GATEWAY,
  workspace: config.VAULT_WORKSPACE,
  keyId: config.VAULT_KEY_ID,
  keySecret: config.VAULT_KEY_SECRET,
});

async function writeAttestation(job) {
  const signed = (await vault.listSignedMessages(config.VAULT_ACCOUNT_ID)).find(
    (sm) => sm.type === "EIP712" && sm.data?.message?.salt === job.message.salt && sm.data?.message?.data === job.hash,
  );
  if (signed === undefined) throw new Error("Vault executed the request, but its signed message is not listed");
  const digest = attestationDigest(EAS_DOMAIN, job.message);
  const signature = await ethSignatureFromVault(signed.signature, digest, signed.address);
  const file = attestationFile({ message: job.message, signature, signer: signed.address });
  if (opts["to-registry"] && !fs.existsSync(path.join(repoRoot, profilePath(EAS_DOMAIN.chainId, file.signer)))) {
    throw new Error(`${file.signer} has no profile in auditors/, so its attestation does not go in the registry`);
  }
  const target = attestationPath(outRoot, job.descriptor, file.signer);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, formatAttestationFile(file));
  return target;
}

let failures = 0;
try {
  for (const job of jobs) {
    const note = {
      title: `ERC-7730 attestation of ${path.basename(job.descriptor)}`,
      content:
        `EAS attestation (ERC-8176) of ${job.descriptor}, descriptor hash ${job.hash}. ` +
        "Approve only after reviewing this exact version of the descriptor.",
    };
    job.request = await vault.createSignMessage(config.VAULT_ACCOUNT_ID, typedDataToSign(job.message), note);
    console.log(`${job.descriptor}: request ${job.request.id} created, waiting for the approvals`);
  }
} catch (error) {
  fail(error.message);
}

const deadline = Date.now() + timeoutMs;
let pending = [...jobs];
while (pending.length > 0) {
  for (const job of pending) {
    try {
      const request = await vault.getRequest(job.request.id);
      if (!END_STATES.has(request.state)) continue;
      job.done = true;
      if (request.state !== "EXECUTED") {
        failures += 1;
        console.error(`${job.descriptor}: request ${job.request.id} ended ${request.state}`);
        continue;
      }
      console.log(`${job.descriptor}: attested in ${path.relative(process.cwd(), await writeAttestation(job))}`);
    } catch (error) {
      job.done = true;
      failures += 1;
      console.error(`${job.descriptor}: ${error.message}`);
    }
  }
  pending = pending.filter((job) => !job.done);
  if (pending.length === 0) break;
  if (Date.now() > deadline) {
    failures += pending.length;
    for (const job of pending) console.error(`${job.descriptor}: request ${job.request.id} still not executed`);
    break;
  }
  await new Promise((resolve) => setTimeout(resolve, POLL_MS));
}
process.exitCode = failures > 0 ? 1 : 0;
