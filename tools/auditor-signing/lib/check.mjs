// Checks of the attestation files under registry/**/sigs/. The first one keeps test signatures out
// of the registry: a signer needs a profile in auditors/, and test keys never get one.

import fs from "node:fs";
import path from "node:path";
import { getAddress, isAddress } from "viem";
import {
  ATTEST_TYPES,
  EAS_DOMAIN,
  ERC8176_SCHEMA,
  canonicalize,
  descriptorHash,
  offchainUid,
  recoverAttestationSigner,
} from "./attestation.mjs";

const SIG_NAME = /^(?<descriptor>.+)\.eip155-(?<chainId>\d+)-(?<signer>0x[0-9a-fA-F]{40})\.json$/;

/** The profile file of an auditor, relative to the repository root. */
export const profilePath = (chainId, signer) => `auditors/eip155-${chainId}-${signer}/profile.json`;

/** Every attestation file of the registry, relative to the repository root. */
export function listAttestationFiles(repoRoot) {
  const found = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(path.join(repoRoot, dir), { withFileTypes: true })) {
      const rel = path.posix.join(dir, entry.name);
      if (entry.isDirectory()) walk(rel);
      else if (path.posix.basename(dir) === "sigs" && entry.name.endsWith(".json")) found.push(rel);
    }
  };
  walk("registry");
  return found.sort();
}

const sameJson = (a, b) => canonicalize(a) === canonicalize(b);
const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);

/**
 * The problems of one attestation file, given relative to the repository root. An empty list means
 * that the file is a valid attestation, by a known auditor, of the current descriptor.
 */
export async function checkAttestation(repoRoot, sigFile) {
  const problems = [];
  const dir = path.posix.dirname(sigFile);
  const match = SIG_NAME.exec(path.posix.basename(sigFile));
  if (!sigFile.startsWith("registry/") || path.posix.basename(dir) !== "sigs" || match === null) {
    return [`an attestation is registry/<project>/sigs/<descriptor>.eip155-<chain>-<signer>.json`];
  }
  const { descriptor, chainId, signer: signerInName } = match.groups;

  let file;
  try {
    file = JSON.parse(fs.readFileSync(path.join(repoRoot, sigFile), "utf8"));
  } catch (error) {
    return [`not valid JSON: ${error.message}`];
  }
  if (!isAddress(file?.signer ?? "", { strict: false }) || !file.sig?.message || !file.sig?.signature) {
    return ["it needs `signer`, `sig.message` and `sig.signature`"];
  }
  const signer = getAddress(file.signer);

  if (signerInName !== signer) {
    problems.push(`the file name names ${signerInName}, but the signer is ${signer}`);
  }
  const profile = profilePath(chainId, signer);
  if (!fs.existsSync(path.join(repoRoot, profile))) {
    problems.push(
      `${signer} is not a known auditor (no ${profile}). Test keys, such as minivault ones, never get a profile, so their attestations stay out of the registry.`,
    );
  } else {
    const id = JSON.parse(fs.readFileSync(path.join(repoRoot, profile), "utf8")).id;
    if (id !== `eip155:${chainId}:${signer}`) problems.push(`${profile} has the id ${id}`);
  }

  const { sig } = file;
  // The chain ID may be a string or a number: both sign the same digest.
  const domain = isObject(sig.domain) ? { ...sig.domain, chainId: String(sig.domain.chainId) } : sig.domain;
  if (!sameJson(domain, EAS_DOMAIN) || domain?.chainId !== chainId) {
    problems.push("the EIP-712 domain is not the EAS one of the file name's chain");
  }
  if (!sameJson(sig.types, ATTEST_TYPES) || sig.primaryType !== "Attest") {
    problems.push("the EIP-712 types are not the EAS Attest ones");
  }
  if (sig.message.schema !== ERC8176_SCHEMA) problems.push(`the schema is not ERC-8176 (${ERC8176_SCHEMA})`);

  const descriptorFile = path.posix.join(path.posix.dirname(dir), `${descriptor}.json`);
  if (!fs.existsSync(path.join(repoRoot, descriptorFile))) {
    problems.push(`${descriptorFile} does not exist. Remove the attestations of a removed descriptor.`);
  } else {
    let hash;
    try {
      hash = descriptorHash(path.join(repoRoot, descriptorFile), repoRoot);
    } catch (error) {
      problems.push(`cannot hash ${descriptorFile}: ${error.message}`);
    }
    if (hash !== undefined && sig.message.data !== hash) {
      problems.push(`it attests another version of ${descriptorFile}. The auditor must attest the new version.`);
    }
  }

  try {
    if (sig.uid !== offchainUid(sig.message)) problems.push("the uid does not match the message");
    const recovered = await recoverAttestationSigner(sig);
    if (recovered !== signer) problems.push(`the signature recovers to ${recovered}, not to ${signer}`);
  } catch (error) {
    problems.push(`the signature cannot be checked: ${error.message}`);
  }
  return problems;
}
