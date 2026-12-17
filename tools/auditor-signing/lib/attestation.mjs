// ERC-8176 descriptor hash and EAS offchain attestation, in the format of the registry's
// registry/<project>/sigs/<descriptor>.eip155-1-<signer>.json files.

import fs from "node:fs";
import path from "node:path";
import { resolveIncludes } from "./includes.mjs";
import { encodePacked, getAddress, hashTypedData, keccak256, recoverAddress, toHex } from "viem";

/** EAS schema of ERC-8176 descriptor attestations: the data is the descriptor hash. */
export const ERC8176_SCHEMA = "0xe023eef113c1670774801c34b377fdf612dd8a4d2fa92fe382e15bd91fafb5c2";

/** EAS contract on Ethereum mainnet, which offchain attestations name in their domain. */
export const EAS_DOMAIN = Object.freeze({
  name: "EAS Attestation",
  version: "0.26",
  chainId: "1",
  verifyingContract: "0xA1207F3BBa224E2c9c3c6D5aF63D0eb1582Ce587",
});

export const ATTEST_TYPES = Object.freeze({
  Attest: [
    { name: "version", type: "uint16" },
    { name: "schema", type: "bytes32" },
    { name: "recipient", type: "address" },
    { name: "time", type: "uint64" },
    { name: "expirationTime", type: "uint64" },
    { name: "revocable", type: "bool" },
    { name: "refUID", type: "bytes32" },
    { name: "data", type: "bytes" },
    { name: "salt", type: "bytes32" },
  ],
});

export const EIP712_DOMAIN_TYPE = Object.freeze([
  { name: "name", type: "string" },
  { name: "version", type: "string" },
  { name: "chainId", type: "uint256" },
  { name: "verifyingContract", type: "address" },
]);

const OFFCHAIN_VERSION = 2;
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const ZERO_BYTES32 = `0x${"0".repeat(64)}`;

/** A JCS string: RFC 8785 §3.2.2.2 refuses lone surrogates, which JSON.parse lets through. */
function canonicalString(value) {
  if (!value.isWellFormed()) throw new Error(`JCS cannot represent a lone surrogate in ${JSON.stringify(value)}`);
  return JSON.stringify(value);
}

/**
 * RFC 8785 (JCS) canonical form of parsed JSON: object keys sorted by UTF-16 code units, no
 * whitespace, and the ECMAScript serialization of strings and numbers, which JCS adopts.
 */
export function canonicalize(value) {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new Error(`JCS cannot represent the number ${value}`);
    }
    return typeof value === "string" ? canonicalString(value) : JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((key) => `${canonicalString(key)}:${canonicalize(value[key])}`).join(",")}}`;
}

/**
 * ERC-8176 descriptor hash of a descriptor file: keccak256 of the JCS form of the descriptor with
 * its `includes` resolved (see includes.mjs), not of the file bytes. Includes must stay in `root`.
 */
export function descriptorHash(file, root) {
  const descriptor = JSON.parse(fs.readFileSync(file, "utf8"));
  return keccak256(toHex(canonicalize(resolveIncludes(descriptor, path.dirname(path.resolve(file)), root))));
}

/** The EAS message of an attestation of the given descriptor hash. */
export function attestMessage({ hash, time, salt }) {
  return {
    version: OFFCHAIN_VERSION,
    schema: ERC8176_SCHEMA,
    recipient: ZERO_ADDRESS,
    time: String(time),
    expirationTime: "0",
    revocable: true,
    refUID: ZERO_BYTES32,
    data: hash,
    salt,
  };
}

/**
 * EAS offchain UID, version 2 (EAS SDK `getOffchainUID`). Like the SDK, it packs the schema UID as
 * the UTF-8 bytes of its hex string, not as 32 bytes.
 */
export function offchainUid(message) {
  return keccak256(
    encodePacked(
      ["uint16", "bytes", "address", "address", "uint64", "uint64", "bool", "bytes32", "bytes", "bytes32", "uint32"],
      [
        message.version,
        toHex(message.schema),
        message.recipient,
        ZERO_ADDRESS,
        BigInt(message.time),
        BigInt(message.expirationTime),
        message.revocable,
        message.refUID,
        message.data,
        message.salt,
        0,
      ],
    ),
  );
}

/** The EIP-712 data that Vault signs. It declares EIP712Domain, which the sigs/ file leaves out. */
export function typedDataToSign(message) {
  return {
    types: { EIP712Domain: EIP712_DOMAIN_TYPE, ...ATTEST_TYPES },
    primaryType: "Attest",
    domain: { ...EAS_DOMAIN },
    message,
  };
}

/** The EIP-712 digest of an attestation, with its values as viem expects them. */
export function attestationDigest(domain, message) {
  return hashTypedData({
    domain: { ...domain, chainId: BigInt(domain.chainId) },
    types: ATTEST_TYPES,
    primaryType: "Attest",
    message: {
      ...message,
      time: BigInt(message.time),
      expirationTime: BigInt(message.expirationTime),
    },
  });
}

/** The address that signed an attestation, from its `{ v, r, s }` signature. */
export async function recoverAttestationSigner(sig) {
  const { v, r, s } = sig.signature;
  const hash = attestationDigest(sig.domain, sig.message);
  return getAddress(await recoverAddress({ hash, signature: { r, s, v: BigInt(v) } }));
}

/** The content of a sigs/ file, in the field order of the registry's existing attestations. */
export function attestationFile({ message, signature, signer }) {
  return {
    sig: {
      version: OFFCHAIN_VERSION,
      uid: offchainUid(message),
      domain: { ...EAS_DOMAIN },
      primaryType: "Attest",
      message,
      types: ATTEST_TYPES,
      signature,
    },
    signer: getAddress(signer),
  };
}

/** The sigs/ path of an attestation, relative to the descriptor's directory. */
export function sigFileName(descriptorBaseName, signer, chainId = EAS_DOMAIN.chainId) {
  return `sigs/${descriptorBaseName.replace(/\.json$/, "")}.eip155-${chainId}-${getAddress(signer)}.json`;
}

/** JSON text of a sigs/ file: two-space indent, one line per EIP-712 type entry, a final newline. */
export function formatAttestationFile(file) {
  const text = JSON.stringify(file, null, 2).replace(
    /\{\n\s*"name": ("[^"]*"),\n\s*"type": ("[^"]*")\n\s*\}/g,
    "{ \"name\": $1, \"type\": $2 }",
  );
  return `${text}\n`;
}
