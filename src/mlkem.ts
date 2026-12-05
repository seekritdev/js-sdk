import { Aes256Gcm, CipherSuite, HkdfSha512 } from "@hpke/core";
import { MlKem1024 } from "@hpke/ml-kem";
import { SeekritCryptoError } from "./errors.js";
import type { ResolveLayer } from "./types.js";

const suite = new CipherSuite({
  kem: new MlKem1024(),
  kdf: new HkdfSha512(),
  aead: new Aes256Gcm(),
});
const generation =
  /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)(?![\s\S])/i;
const envelope = /^wd3\.([A-Za-z0-9_-]{2090}[AEIMQUYcgkosw048])\.([A-Za-z0-9_-]{64})$/;
function decode(value: string): ArrayBuffer {
  return Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), (c) =>
    c.charCodeAt(0),
  ).buffer;
}

export async function createRecipient(seed: Uint8Array<ArrayBuffer>) {
  try {
    // The HPKE private key retains its backing buffer for later decapsulation.
    const pair = await suite.kem.deriveKeyPair(seed.slice().buffer);
    const publicBytes = new Uint8Array(await suite.kem.serializePublicKey(pair.publicKey));
    const encoded = btoa(String.fromCharCode(...publicBytes))
      .replaceAll("+", "-")
      .replaceAll("/", "_")
      .replace(/=+$/, "");
    return { privateKey: pair.privateKey, publicKey: "mlkem1024." + encoded };
  } finally {
    seed.fill(0);
  }
}

export async function openGrant(
  key: Awaited<ReturnType<typeof createRecipient>>,
  orgId: string,
  tokenId: string,
  layer: ResolveLayer,
) {
  const parts = envelope.exec(layer.wrappedDek);
  if (!parts || parts[0] !== layer.wrappedDek || !generation.test(layer.keyGeneration ?? "")) {
    throw new SeekritCryptoError("MALFORMED_BLOB", "invalid ML-KEM-1024 environment grant");
  }
  const info = new TextEncoder().encode(
    JSON.stringify([
      "seekrit/environment-grant/wd3",
      orgId,
      layer.environmentId,
      "service_token",
      tokenId,
      layer.keyGeneration,
      key.publicKey,
    ]),
  );
  try {
    return new Uint8Array(
      await suite.open(
        { recipientKey: key.privateKey, enc: decode(parts[1]!), info },
        decode(parts[2]!),
      ),
    );
  } catch {
    throw new SeekritCryptoError("DECRYPT_FAILED", "ML-KEM-1024 grant authentication failed");
  }
}
