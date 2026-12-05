/**
 * Zero-knowledge read path, byte-compatible with `@seekrit/crypto` and
 * `crates/seekrit-core`. Pure WebCrypto — no runtime built-ins — so it runs
 * unchanged on Node, Bun, Deno, browsers, and Cloudflare Workers.
 *
 * Blob formats (all segments base64url, no padding):
 *   token       skt_<id>_v2.<auth secret>.<pkcs8 private key>
 *   wrapped DEK wd1.<ephemeral pub (raw SEC1)>.<hkdf salt>.<iv>.<ciphertext||tag>
 *   secret      sc1.<iv>.<ciphertext||tag>
 */
import { SeekritCryptoError } from "./errors.js";
import { interpolateSecrets } from "./interpolate.js";
import type { ResolveLayer, ResolveResponse } from "./types.js";

const HKDF_INFO = "seekrit/wrap-dek/v1";
// Only the first two underscores are separators; the key segment may contain "_".
const TOKEN_RE = /^(skt_[0-9A-Za-z]+)_(?:v2\.[A-Za-z0-9_-]{43}\.)?([A-Za-z0-9_-]+)$/;

const UPGRADED_TOKEN = /^(skt_[0-9A-Za-z]+)_v3\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{85}[AQgw])$/;

function utf8Encode(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

function utf8Decode(bytes: Uint8Array): string {
  return new TextDecoder().decode(bytes);
}

function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  const base64 = text.replaceAll("-", "+").replaceAll("_", "/");
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function splitBlob(blob: string, prefix: string, segments: number): string[] {
  const parts = blob.split(".");
  if (parts[0] !== prefix) {
    throw new SeekritCryptoError(
      "UNSUPPORTED_VERSION",
      `expected a "${prefix}" blob, got "${parts[0] ?? ""}"`,
    );
  }
  if (parts.length !== segments + 1 || parts.some((p) => p.length === 0)) {
    throw new SeekritCryptoError("MALFORMED_BLOB", `malformed "${prefix}" blob`);
  }
  return parts.slice(1);
}

/** AAD binding a secret ciphertext to its environment and name. */
export function secretAad(environmentId: string, name: string): string {
  return `${environmentId}/${name}`;
}

async function deriveWrappingKey(
  ownPrivateKey: CryptoKey,
  peerPublicKey: CryptoKey,
  salt: Uint8Array,
): Promise<CryptoKey> {
  const ecdh = { name: "ECDH", public: peerPublicKey } as unknown as EcdhKeyDeriveParams;
  const sharedBits = await crypto.subtle.deriveBits(ecdh, ownPrivateKey, 256);
  const hkdfKey = await crypto.subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: salt as BufferSource,
      info: utf8Encode(HKDF_INFO) as BufferSource,
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
}

/** The P-256 private key recovered from a `skt_...` service token. */
export class TokenKey {
  private constructor(
    readonly tokenId: string,
    private readonly privateKey: CryptoKey,
    private readonly seed?: string,
  ) {}

  private recipient?: ReturnType<typeof import("./mlkem.js").createRecipient>;

  static async parse(token: string): Promise<TokenKey> {
    const upgraded = UPGRADED_TOKEN.exec(token);
    const match = upgraded ?? TOKEN_RE.exec(token);
    if (!match || match[0] !== token) {
      throw new SeekritCryptoError("MALFORMED_TOKEN", "not a valid seekrit service token");
    }
    const tokenId = match[1]!;
    const keyB64 = upgraded ? upgraded[3]! : match[2]!;
    try {
      const privateKey = await crypto.subtle.importKey(
        "pkcs8",
        fromBase64Url(keyB64) as BufferSource,
        { name: "ECDH", namedCurve: "P-256" },
        false,
        ["deriveBits"],
      );
      return new TokenKey(tokenId, privateKey, upgraded?.[4]);
    } catch {
      throw new SeekritCryptoError("MALFORMED_TOKEN", "service token private key is corrupted");
    }
  }

  async openLayer(layer: ResolveLayer, orgId: string): Promise<Uint8Array> {
    if (layer.keyGeneration === undefined || layer.keyGeneration === "legacy") {
      if (layer.recipient != null) throw new SeekritCryptoError("MALFORMED_BLOB", "unexpected legacy grant recipient");
      return this.unwrapDek(layer.wrappedDek);
    }
    if (!this.seed || !orgId || !layer.environmentId || layer.recipient?.principalType !== "service_token" ||
        layer.recipient.principalId !== this.tokenId) {
      throw new SeekritCryptoError("DECRYPT_FAILED", "grant does not address this environment and service token");
    }
    const { createRecipient, openGrant } = await import("./mlkem.js");
    this.recipient ??= createRecipient(fromBase64Url(this.seed));
    return openGrant(await this.recipient, orgId, this.tokenId, layer);
  }

  /** Recover a 32-byte environment DEK from a `wd1.` blob. */
  async unwrapDek(wrapped: string): Promise<Uint8Array> {
    const [ephB64, saltB64, ivB64, ctB64] = splitBlob(wrapped, "wd1", 4);
    const ephemeralKey = await crypto.subtle.importKey(
      "raw",
      fromBase64Url(ephB64) as BufferSource,
      { name: "ECDH", namedCurve: "P-256" },
      false,
      [],
    );
    const wrappingKey = await deriveWrappingKey(
      this.privateKey,
      ephemeralKey,
      fromBase64Url(saltB64),
    );
    try {
      const dek = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: fromBase64Url(ivB64) as BufferSource },
        wrappingKey,
        fromBase64Url(ctB64) as BufferSource,
      );
      return new Uint8Array(dek);
    } catch {
      throw new SeekritCryptoError(
        "DECRYPT_FAILED",
        "DEK unwrap failed: wrong private key or tampered grant",
      );
    }
  }
}

/** Decrypt an `sc1.` secret ciphertext to its UTF-8 plaintext. */
export async function decryptSecret(dek: Uint8Array, blob: string, aad: string): Promise<string> {
  const [ivB64, ctB64] = splitBlob(blob, "sc1", 2);
  const key = await crypto.subtle.importKey("raw", dek as BufferSource, { name: "AES-GCM" }, false, [
    "decrypt",
  ]);
  try {
    const plaintext = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: fromBase64Url(ivB64) as BufferSource,
        additionalData: utf8Encode(aad) as BufferSource,
      },
      key,
      fromBase64Url(ctB64) as BufferSource,
    );
    return utf8Decode(new Uint8Array(plaintext));
  } catch {
    throw new SeekritCryptoError(
      "DECRYPT_FAILED",
      "secret decryption failed: wrong key, tampered data, or mismatched context",
    );
  }
}

/**
 * Decrypt every layer and merge by precedence. Layers arrive lowest precedence
 * first (composed groups, then the app environment); later layers overwrite
 * earlier ones on a name collision.
 *
 * `${OTHER_SECRET}` references are then expanded over the merged result (so a
 * reference sees whichever layer won the name) — pass `{ interpolate: false }`
 * to get the stored text instead.
 */
export async function materialize(
  response: ResolveResponse,
  key: TokenKey,
  options: { interpolate?: boolean } = {},
): Promise<Record<string, string>> {
  const merged: Record<string, string> = {};
  for (const layer of response.layers) {
    const dek = await key.openLayer(layer, response.scope.orgId);
    for (const secret of layer.secrets) {
      merged[secret.name] = await decryptSecret(
        dek,
        secret.ciphertext,
        secretAad(layer.environmentId, secret.name),
      );
    }
  }
  return options.interpolate === false ? merged : interpolateSecrets(merged).values;
}

/** Extract only the independent auth credential. Never fall back to a raw token. */
export function serviceTokenAuth(token: string): string {
  const upgraded = UPGRADED_TOKEN.exec(token);
  if (upgraded && upgraded[0] === token) return upgraded[1] + "_v2." + upgraded[2];
  const match = /^(skt_[0-9A-Za-z]+_v2\.[A-Za-z0-9_-]{43})(?:\.[A-Za-z0-9_-]+)?$/.exec(token);
  const auth = match?.[1];
  if (!match || match[0] !== token || !auth) {
    throw new SeekritCryptoError(
      "MALFORMED_TOKEN",
      "a v2 service token is required for API access; replace legacy tokens in the dashboard",
    );
  }
  return auth;
}
