// Configuration of attest.mjs, and where it writes attestations.

import fs from "node:fs";
import path from "node:path";
import { sigFileName } from "./attestation.mjs";

const REQUIRED = ["VAULT_GATEWAY", "VAULT_WORKSPACE", "VAULT_KEY_ID", "VAULT_KEY_SECRET", "VAULT_ACCOUNT_ID"];

/** KEY=value lines of a .env file, as setup.sh writes them (values may be quoted). */
export function parseEnvFile(text) {
  const values = {};
  for (const line of text.split("\n")) {
    const match = /^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line);
    if (match === null) continue;
    values[match[1]] = match[2].trim().replace(/^'(.*)'$/, "$1").replace(/^"(.*)"$/, "$1");
  }
  return values;
}

/**
 * The agora.env of the workspace that setup.sh set up last, from .minivault/.env: the default
 * configuration of attest.mjs.
 */
export function defaultEnvFile(repoRoot) {
  const runs = process.env.MINIVAULT_STATE_DIR ?? path.join(repoRoot, ".minivault");
  const config = path.join(runs, ".env");
  if (!fs.existsSync(config)) return null;
  const { MINIVAULT_URL, MINIVAULT_WORKSPACE } = parseEnvFile(fs.readFileSync(config, "utf8"));
  if (!MINIVAULT_URL || !MINIVAULT_WORKSPACE) return null;
  return path.join(runs, new URL(MINIVAULT_URL).host, MINIVAULT_WORKSPACE, "agora.env");
}

/** The Vault configuration: the env file, then the environment, which wins. */
export function loadVaultConfig(envFile) {
  const fromFile = envFile !== null && fs.existsSync(envFile) ? parseEnvFile(fs.readFileSync(envFile, "utf8")) : {};
  const config = Object.fromEntries(REQUIRED.map((key) => [key, process.env[key] ?? fromFile[key]]));
  const missing = REQUIRED.filter((key) => !config[key] || config[key] === "placeholder");
  if (missing.length > 0) {
    throw new Error(`missing ${missing.join(", ")}. Give the agora.env of the workspace with --env, or set them.`);
  }
  return config;
}

/**
 * The PEM private key of the API user, which approves the creation step of its requests: the key
 * file given with --key, else VAULT_ACCOUNT_SELF_MANAGED_SK (as Agora reads it), else the
 * agora-operator.pem that setup.sh writes next to agora.env.
 */
export function loadApiUserKey(envFile, keyFile) {
  if (keyFile === undefined || keyFile === null) {
    if (process.env.VAULT_ACCOUNT_SELF_MANAGED_SK) return process.env.VAULT_ACCOUNT_SELF_MANAGED_SK;
  }
  const file = keyFile ?? (envFile ? path.join(path.dirname(envFile), "agora-operator.pem") : null);
  if (file === null || !fs.existsSync(file)) {
    throw new Error("no key of the API user. Give it with --key, or set VAULT_ACCOUNT_SELF_MANAGED_SK.");
  }
  return fs.readFileSync(file, "utf8");
}

/** A minivault is a test Vault: its keys are not secret, so its attestations never go in the registry. */
export const isMinivault = (gateway) => new URL(gateway).host.split(".").includes("minivault");

/** The default output root for a Vault: inside .minivault/, which git ignores. */
export const defaultOutRoot = (repoRoot, gateway, workspace) =>
  path.join(repoRoot, ".minivault", new URL(gateway).host, workspace, "attestations");

/**
 * The descriptor path relative to the repository root, checked: a JSON descriptor under registry/,
 * not a test or an attestation.
 */
export function registryDescriptor(repoRoot, file) {
  const rel = path.relative(repoRoot, path.resolve(file)).split(path.sep).join("/");
  const parts = rel.split("/");
  if (parts[0] !== "registry" || !rel.endsWith(".json") || parts.some((p) => ["tests", "testsv2", "sigs"].includes(p))) {
    throw new Error(`${file} is not a descriptor of registry/`);
  }
  if (!fs.existsSync(path.join(repoRoot, rel))) throw new Error(`${file} does not exist`);
  return rel;
}

/** Where the attestation of a descriptor goes: <outRoot>/<descriptor dir>/sigs/<name>.eip155-1-<signer>.json. */
export const attestationPath = (outRoot, descriptorRel, signer) =>
  path.join(outRoot, path.dirname(descriptorRel), sigFileName(path.basename(descriptorRel), signer));
