// node --test tools/auditor-signing/test/auditor-signing.test.mjs
// The fixtures are a descriptor of the EF registry and its attestation by Cyfrin.

import assert from "node:assert/strict";
import { generateKeyPairSync, verify } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  attestMessage,
  attestationDigest,
  attestationFile,
  canonicalize,
  descriptorHash,
  formatAttestationFile,
  offchainUid,
  recoverAttestationSigner,
  sigFileName,
  typedDataToSign,
} from "../lib/attestation.mjs";
import { checkAttestation, listAttestationFiles } from "../lib/check.mjs";
import { attestationPath, isMinivault, loadApiUserKey, parseEnvFile, registryDescriptor } from "../lib/config.mjs";
import { VaultError, ethSignatureFromVault, makeVaultClient, signApiChallenge } from "../lib/vault.mjs";

const fixtures = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures");
const DESCRIPTOR = "calldata-AggregationRouterV3.json";
const CYFRIN = "0x3846c3A30E62075Fa916216b35EF04B8F53931f6";
const SIG = `calldata-AggregationRouterV3.eip155-1-${CYFRIN}.json`;
const descriptorText = fs.readFileSync(path.join(fixtures, DESCRIPTOR), "utf8");
const sigText = fs.readFileSync(path.join(fixtures, "sigs", SIG), "utf8");
const cyfrin = JSON.parse(sigText);

describe("canonicalize (RFC 8785)", () => {
  it("sorts keys by UTF-16 code units, as RFC 8785 section 3.2.3 does", () => {
    const keys = ["€", "\r", "דּ", "1", "😀", "\u0080", "ö"];
    // Compare the text: parsing it back would put the integer-like key "1" first again.
    const expected = ["\r", "1", "\u0080", "ö", "€", "😀", "דּ"];
    assert.equal(
      canonicalize(Object.fromEntries(keys.map((k) => [k, 0]))),
      `{${expected.map((k) => `${JSON.stringify(k)}:0`).join(",")}}`,
    );
  });

  it("drops whitespace, recurses, and serializes numbers as ECMAScript does", () => {
    const parsed = JSON.parse('{ "b": [1E21, 0.000001, -0, 10.0], "a": { "y": null, "x": true } }');
    assert.equal(canonicalize(parsed), '{"a":{"x":true,"y":null},"b":[1e+21,0.000001,0,10]}');
  });
});

describe("EAS attestation", () => {
  it("hashes the descriptor as Cyfrin did (ERC-8176)", () => {
    assert.equal(descriptorHash(descriptorText), cyfrin.sig.message.data);
  });

  it("computes Cyfrin's UID", () => {
    assert.equal(offchainUid(cyfrin.sig.message), cyfrin.sig.uid);
  });

  it("recovers Cyfrin as the signer", async () => {
    assert.equal(await recoverAttestationSigner(cyfrin.sig), CYFRIN);
  });

  it("writes the file exactly as Cyfrin's", () => {
    const rebuilt = attestationFile({ message: cyfrin.sig.message, signature: cyfrin.sig.signature, signer: CYFRIN });
    assert.equal(formatAttestationFile(rebuilt), sigText);
  });

  it("names the file after the descriptor and the checksummed signer", () => {
    assert.equal(sigFileName(DESCRIPTOR, CYFRIN.toLowerCase()), `sigs/${SIG}`);
  });

  it("builds the message and the data that Vault signs", () => {
    const message = attestMessage({ hash: cyfrin.sig.message.data, time: 1785288536, salt: cyfrin.sig.message.salt });
    assert.deepEqual(message, cyfrin.sig.message);
    const typed = typedDataToSign(message);
    assert.equal(typed.primaryType, "Attest");
    assert.deepEqual(typed.types.EIP712Domain.map((f) => f.name), ["name", "version", "chainId", "verifyingContract"]);
    assert.deepEqual(typed.domain, cyfrin.sig.domain);
  });
});

describe("Vault signature", () => {
  const digest = attestationDigest(cyfrin.sig.domain, cyfrin.sig.message);
  const { r, s, v } = cyfrin.sig.signature;
  const b64 = (hex) => Buffer.from(hex.slice(2), "hex").toString("base64");

  it("turns r and s in base64 and v in 0/1 into v 27/28", async () => {
    const signature = await ethSignatureFromVault({ r: b64(r), s: b64(s), v: v - 27 }, digest, CYFRIN);
    assert.deepEqual(signature, { v, r, s });
  });

  it("finds v when Vault gives none", async () => {
    const signature = await ethSignatureFromVault({ r: b64(r), s: b64(s), v: null }, digest, CYFRIN);
    assert.deepEqual(signature, { v, r, s });
  });

  it("refuses a signature that does not recover to the Vault address", async () => {
    await assert.rejects(
      ethSignatureFromVault({ r: b64(r), s: b64(s), v: v - 27 }, digest, "0x0000000000000000000000000000000000000001"),
    );
  });
});

describe("API challenge", () => {
  it("signs the decoded payload as a compact ES256 JWS that the API user's public key verifies", () => {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const pem = privateKey.export({ type: "pkcs8", format: "pem" });
    const payload = Buffer.from([0xf8, 0x01, 0x02, 0x03]).toString("base64url");
    const jws = signApiChallenge(pem, payload);
    const [header, body, signature] = jws.split(".");
    assert.deepEqual(JSON.parse(Buffer.from(header, "base64url")), { alg: "ES256", typ: "JWT" });
    assert.equal(body, payload);
    const valid = verify("sha256", Buffer.from(`${header}.${body}`), { key: publicKey, dsaEncoding: "ieee-p1363" }, Buffer.from(signature, "base64url"));
    assert.equal(valid, true);
  });
});

describe("Vault client", () => {
  const jwt = (exp) => `h.${Buffer.from(JSON.stringify({ exp })).toString("base64url")}.s`;
  const ok = (json) => ({ ok: true, status: 200, json: async () => ({ result: { data: { json } } }) });

  it("authenticates once, then calls tRPC with superjson-wrapped input", async () => {
    const calls = [];
    const fetchImpl = async (url, init = {}) => {
      calls.push({ url, init });
      if (url.endsWith("/auth.authenticate")) return ok({ accessToken: jwt(Date.now() / 1000 + 3600) });
      if (url.includes("/requests.create")) return ok({ id: "req-1", state: "INITIAL" });
      return ok({ id: "req-1", state: "PENDING_APPROVAL" });
    };
    const vault = makeVaultClient({ gateway: "https://v.example/api/", workspace: "ws", keyId: "k", keySecret: "s", fetchImpl });
    const created = await vault.createSignMessage("acc", { primaryType: "Attest" }, { title: "t", content: "c" });
    const fetched = await vault.getRequest("req-1");

    assert.deepEqual([created.id, fetched.state], ["req-1", "PENDING_APPROVAL"]);
    assert.equal(calls.length, 3);
    assert.equal(calls[0].url, "https://v.example/api/trpc/auth.authenticate");
    assert.deepEqual(JSON.parse(calls[0].init.body), { json: { workspace: "ws", apiKeyId: "k", apiKeySecret: "s" } });
    assert.equal(calls[1].url, "https://v.example/api/trpc/requests.create");
    assert.match(calls[1].init.headers.authorization, /^Bearer h\./);
    assert.deepEqual(JSON.parse(calls[1].init.body).json.request.data, {
      accountId: "acc",
      message: { type: "EIP712", data: { primaryType: "Attest" } },
    });
    const query = new URL(calls[2].url);
    assert.equal(query.pathname, "/api/trpc/requests.findById");
    assert.deepEqual(JSON.parse(query.searchParams.get("input")), { json: { id: "req-1" } });
  });

  it("reports a tRPC error without the credentials", async () => {
    const fetchImpl = async () => ({
      ok: false,
      status: 401,
      json: async () => ({ error: { json: { message: "Invalid API key", data: { code: "UNAUTHORIZED" } } } }),
    });
    const vault = makeVaultClient({ gateway: "https://v.example/api", workspace: "ws", keyId: "k", keySecret: "s3cret", fetchImpl });
    const error = await vault.getRequest("x").catch((e) => e);
    assert.ok(error instanceof VaultError);
    assert.equal(error.message, "Vault auth.authenticate failed (UNAUTHORIZED): Invalid API key");
    assert.doesNotMatch(error.message, /s3cret/);
  });

  it("walks the pages of signed messages until one matches", async () => {
    const pages = [];
    const fetchImpl = async (url) => {
      if (url.endsWith("/auth.authenticate")) return ok({ accessToken: jwt(Date.now() / 1000 + 3600) });
      const { page } = JSON.parse(new URL(url).searchParams.get("input")).json;
      pages.push(page);
      const results = page === 1 ? [{ id: "a" }] : page === 2 ? [{ id: "b" }, { id: "c" }] : [];
      return ok({ page, next: page < 3 ? page + 1 : null, prev: null, pageSize: 30, total: 3, results });
    };
    const vault = makeVaultClient({ gateway: "https://v.example/api", workspace: "ws", keyId: "k", keySecret: "s", fetchImpl });
    assert.equal((await vault.findSignedMessage("acc", (sm) => sm.id === "c")).id, "c");
    assert.deepEqual(pages, [1, 2]);
    pages.length = 0;
    assert.equal(await vault.findSignedMessage("acc", (sm) => sm.id === "z"), undefined);
    assert.deepEqual(pages, [1, 2, 3]);
  });
});

describe("check of the registry's attestations", () => {
  const SIG_PATH = `registry/1inch/sigs/${SIG}`;
  const repo = ({ profile = true, descriptor = descriptorText, sig = sigText } = {}) => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "auditor-signing-"));
    fs.mkdirSync(path.join(root, "registry/1inch/sigs"), { recursive: true });
    fs.writeFileSync(path.join(root, "registry/1inch", DESCRIPTOR), descriptor);
    fs.writeFileSync(path.join(root, SIG_PATH), sig);
    if (profile) {
      fs.mkdirSync(path.join(root, `auditors/eip155-1-${CYFRIN}`), { recursive: true });
      fs.writeFileSync(path.join(root, `auditors/eip155-1-${CYFRIN}/profile.json`), JSON.stringify({ id: `eip155:1:${CYFRIN}` }));
    }
    return root;
  };

  it("accepts an attestation of the current descriptor by a known auditor", async () => {
    const root = repo();
    assert.deepEqual(listAttestationFiles(root), [SIG_PATH]);
    assert.deepEqual(await checkAttestation(root, SIG_PATH), []);
  });

  it("refuses a signer without a profile, such as a minivault key", async () => {
    const problems = await checkAttestation(repo({ profile: false }), SIG_PATH);
    assert.equal(problems.length, 1);
    assert.match(problems[0], /is not a known auditor/);
  });

  it("refuses an attestation of another version of the descriptor", async () => {
    const changed = descriptorText.replace(/"\$schema"/, '"$id": "changed", "$schema"');
    const problems = await checkAttestation(repo({ descriptor: changed }), SIG_PATH);
    assert.deepEqual(problems.length, 1);
    assert.match(problems[0], /attests another version/);
  });

  it("refuses a tampered message", async () => {
    const tampered = sigText.replace('"time": "1785288536"', '"time": "1785288537"');
    const problems = await checkAttestation(repo({ sig: tampered }), SIG_PATH);
    assert.ok(problems.some((p) => /uid does not match/.test(p)));
    assert.ok(problems.some((p) => /signature recovers to/.test(p)));
  });
});

describe("configuration", () => {
  it("tells a minivault from another Vault", () => {
    assert.equal(isMinivault("https://erc7730audit.minivault.ledger-stg.com/api"), true);
    assert.equal(isMinivault("https://vault.ledger.com/api"), false);
  });

  it("reads quoted and unquoted .env values", () => {
    assert.deepEqual(parseEnvFile("# comment\nA='x y'\nB=\"z\"\nC=plain\n"), { A: "x y", B: "z", C: "plain" });
  });

  it("takes descriptors of registry/ only", () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "auditor-signing-"));
    fs.mkdirSync(path.join(root, "registry/p/tests"), { recursive: true });
    fs.writeFileSync(path.join(root, "registry/p/calldata-x.json"), "{}");
    fs.writeFileSync(path.join(root, "registry/p/tests/calldata-x.tests.json"), "{}");
    assert.equal(registryDescriptor(root, path.join(root, "registry/p/calldata-x.json")), "registry/p/calldata-x.json");
    assert.throws(() => registryDescriptor(root, path.join(root, "registry/p/tests/calldata-x.tests.json")));
    assert.throws(() => registryDescriptor(root, path.join(root, "README.md")));
  });

  it("mirrors the registry tree under the output root", () => {
    assert.equal(
      attestationPath("/out", "registry/1inch/calldata-AggregationRouterV3.json", CYFRIN),
      `/out/registry/1inch/sigs/${SIG}`,
    );
  });

  it("prefers the --key file to VAULT_ACCOUNT_SELF_MANAGED_SK, and that to agora-operator.pem", (t) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "auditor-signing-"));
    const env = path.join(dir, "agora.env");
    fs.writeFileSync(path.join(dir, "agora-operator.pem"), "default");
    fs.writeFileSync(path.join(dir, "other.pem"), "explicit");
    const saved = process.env.VAULT_ACCOUNT_SELF_MANAGED_SK;
    t.after(() => {
      if (saved === undefined) delete process.env.VAULT_ACCOUNT_SELF_MANAGED_SK;
      else process.env.VAULT_ACCOUNT_SELF_MANAGED_SK = saved;
    });
    process.env.VAULT_ACCOUNT_SELF_MANAGED_SK = "from-env";
    assert.equal(loadApiUserKey(env, path.join(dir, "other.pem")), "explicit");
    assert.equal(loadApiUserKey(env, undefined), "from-env");
    delete process.env.VAULT_ACCOUNT_SELF_MANAGED_SK;
    assert.equal(loadApiUserKey(env, undefined), "default");
    assert.throws(() => loadApiUserKey(env, path.join(dir, "missing.pem")), /no key of the API user/);
  });
});
