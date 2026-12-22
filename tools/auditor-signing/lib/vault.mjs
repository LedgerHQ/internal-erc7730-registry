// Minimal client of the Vault v2 (revault) tRPC API, for SIGN_MESSAGE requests of EIP-712 data.
// It speaks the tRPC v11 wire format with the superjson transformer, which wraps plain values as
// { json: ... }. Errors never include the credentials or the request body.

import { createPrivateKey, sign } from "node:crypto";
import { getAddress, recoverAddress } from "viem";

export class VaultError extends Error {
  constructor(procedure, status, message, code) {
    super(`Vault ${procedure} failed (${code ?? status}): ${message}`);
    this.name = "VaultError";
    this.code = code;
  }
}

/** Request states after which a request no longer changes (revault RequestState). */
export const END_STATES = new Set(["EXECUTED", "FAILED", "ABORTED", "BLOCKED", "EXPIRED"]);

const PAGE_SIZE = 30; // The largest page that revault's list procedures accept.

function jwtExpiresAt(token) {
  try {
    const payload = JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString("utf8"));
    return typeof payload.exp === "number" ? payload.exp * 1000 : 0;
  } catch {
    return 0;
  }
}

/**
 * A client bound to one workspace and one API user. It authenticates lazily, and again when the
 * access token is about to expire, since approvals by people can take a while.
 */
export function makeVaultClient({ gateway, workspace, keyId, keySecret, fetchImpl = fetch }) {
  const base = `${gateway.replace(/\/+$/, "")}/trpc`;
  let token = null;

  async function call(kind, procedure, input, authenticated = true) {
    const headers = { "content-type": "application/json" };
    if (authenticated) headers.authorization = `Bearer ${await accessToken()}`;
    const body = JSON.stringify({ json: input });
    const response =
      kind === "query"
        ? await fetchImpl(`${base}/${procedure}?input=${encodeURIComponent(body)}`, { headers })
        : await fetchImpl(`${base}/${procedure}`, { method: "POST", headers, body });
    const payload = await response.json().catch(() => null);
    const error = payload?.error?.json ?? payload?.error;
    if (!response.ok || error) {
      throw new VaultError(procedure, response.status, error?.message ?? response.statusText, error?.data?.code);
    }
    return payload.result.data.json;
  }

  async function accessToken() {
    if (token !== null && jwtExpiresAt(token) > Date.now() + 30_000) return token;
    const auth = await call(
      "mutation",
      "auth.authenticate",
      { workspace, apiKeyId: keyId, apiKeySecret: keySecret },
      false,
    );
    token = auth.accessToken;
    return token;
  }

  return {
    /** Create a SIGN_MESSAGE request of EIP-712 data on an account. */
    createSignMessage: (accountId, typedData, note) =>
      call("mutation", "requests.create", {
        request: {
          type: "SIGN_MESSAGE",
          data: { accountId, message: { type: "EIP712", data: typedData } },
          note,
        },
        waitForChallenges: false,
      }),
    getRequest: (id) => call("query", "requests.findById", { id }),
    /** The challenge that the API user signs to approve its step of a request. */
    getChallenge: async (id) => (await call("query", "requests.getChallenge", { id })).challenge,
    /** Approve a step of a request as the API user, with its signature of the challenge. */
    approve: (id, signature) => call("mutation", "requests.approve", { id, data: { challengeType: "API", signature } }),
    /**
     * The first signed message of an account that matches, or undefined. It walks the pages
     * (revault's `page`/`next`) until it finds one, as the list holds every message of the account.
     */
    findSignedMessage: async (accountId, matches) => {
      for (let page = 1; page !== null; ) {
        const result = await call("query", "signedMessages.list", { accountId, page, pageSize: PAGE_SIZE });
        const found = (Array.isArray(result) ? result : result.results).find(matches);
        if (found !== undefined) return found;
        page = Array.isArray(result) ? null : (result.next ?? null);
      }
      return undefined;
    },
  };
}

/**
 * The signature of an API challenge, as Agora makes it: a compact ES256 JWS of the decoded
 * `payload.approve` bytes, with the P-256 key of the API user (PEM).
 */
export function signApiChallenge(privateKeyPem, approvePayload) {
  const payload = Buffer.from(approvePayload, "base64url");
  const header = Buffer.from(JSON.stringify({ alg: "ES256", typ: "JWT" })).toString("base64url");
  const input = `${header}.${payload.toString("base64url")}`;
  const key = createPrivateKey(privateKeyPem);
  const signature = sign("sha256", Buffer.from(input), { key, dsaEncoding: "ieee-p1363" });
  return `${input}.${signature.toString("base64url")}`;
}

const base64ToHex = (value) => `0x${Buffer.from(value, "base64").toString("hex").padStart(64, "0")}`;

/**
 * The `{ v, r, s }` of a Vault signature (r and s in base64, v 0, 1 or null), checked against the
 * digest: it must recover to the address that Vault reports for the signing key.
 */
export async function ethSignatureFromVault(vaultSignature, digest, address) {
  const r = base64ToHex(vaultSignature.r);
  const s = base64ToHex(vaultSignature.s);
  const expected = getAddress(address);
  const candidates = vaultSignature.v === null || vaultSignature.v === undefined ? [27, 28] : [vaultSignature.v + 27];
  for (const v of candidates) {
    const recovered = await recoverAddress({ hash: digest, signature: { r, s, v: BigInt(v) } }).catch(() => null);
    if (recovered !== null && getAddress(recovered) === expected) return { v, r, s };
  }
  throw new Error(`the Vault signature does not recover to ${expected}`);
}
