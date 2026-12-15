import { bytesToBase64, publicKeyId, updateSignMaterial } from "../src/sign";

export async function makeSigner() {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as {
    publicKey: Parameters<typeof crypto.subtle.exportKey>[1];
    privateKey: Parameters<typeof crypto.subtle.exportKey>[1];
  };
  const rawPublicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const keyId = await publicKeyId(rawPublicKey);
  const publicKey = bytesToBase64(rawPublicKey);
  return {
    keyId,
    publicKey,
    async sign(version: string, summary: string, body: string, clientIds: string[], id: string): Promise<string> {
      const message = new TextEncoder().encode(updateSignMaterial(version, summary, body, clientIds, id));
      const signature = new Uint8Array(await crypto.subtle.sign("Ed25519", pair.privateKey, message));
      return bytesToBase64(signature);
    },
  };
}
