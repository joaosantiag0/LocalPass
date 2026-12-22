// Harness do algoritmo de chave da extensão, executado com o mesmo WebCrypto
// do navegador (Bun implementa crypto.subtle):
//
//   ~/.bun/bin/bun run extension/test/devicekey.harness.js
//
// Prova qual algoritmo generateSigningKey escolhe de fato, que a assinatura
// verifica com a chave pública exportada e que o fallback P-256 funciona
// quando o WebCrypto não oferece Ed25519.

await import("../devicekey.js");

const keyApi = globalThis.LPDeviceKey;
if (!keyApi) throw new Error("LPDeviceKey não foi carregado de devicekey.js");

const nonce = "nonce-de-teste-do-harness";

function importParamsFor(alg) {
  return alg === keyApi.ALG_ED25519
    ? { name: "Ed25519" }
    : { name: "ECDSA", namedCurve: "P-256" };
}

function verifyParamsFor(alg) {
  return alg === keyApi.ALG_ED25519
    ? { name: "Ed25519" }
    : { name: "ECDSA", hash: "SHA-256" };
}

async function verifySignature(alg, publicKeyB64, signatureB64, message) {
  const publicKey = await crypto.subtle.importKey(
    "spki",
    keyApi.base64ToBytes(publicKeyB64),
    importParamsFor(alg),
    false,
    ["verify"]
  );
  return crypto.subtle.verify(
    verifyParamsFor(alg),
    publicKey,
    keyApi.base64ToBytes(signatureB64),
    keyApi.challengeMessage(message)
  );
}

const primary = await keyApi.generateSigningKey();
const primarySignature = await keyApi.signChallenge(primary.privateKey, nonce);
const primaryOk = await verifySignature(
  primary.alg,
  primary.publicKeyB64,
  primarySignature,
  nonce
);

// Simula um Chrome sem Ed25519: generateKey("Ed25519") falha e o gerador deve
// cair para ECDSA P-256.
const realSubtle = crypto.subtle;
const noEd25519 = new Proxy(realSubtle, {
  get(target, prop) {
    if (prop === "generateKey") {
      return (algorithm, extractable, usages) => {
        const name = typeof algorithm === "string" ? algorithm : algorithm?.name;
        if (name === "Ed25519") throw new Error("Ed25519 indisponível (simulado)");
        return target.generateKey(algorithm, extractable, usages);
      };
    }
    const value = target[prop];
    return typeof value === "function" ? value.bind(target) : value;
  },
});

const fallback = await keyApi.generateSigningKey(noEd25519);
const fallbackSignature = await keyApi.signChallenge(fallback.privateKey, nonce);
const fallbackOk = await verifySignature(
  fallback.alg,
  fallback.publicKeyB64,
  fallbackSignature,
  nonce
);

const result = {
  protocol: keyApi.PROTOCOL_LABEL,
  primaryAlg: primary.alg,
  primaryPrivateExtractable: primary.privateKey.extractable,
  primarySignVerify: primaryOk,
  fallbackAlg: fallback.alg,
  fallbackPrivateExtractable: fallback.privateKey.extractable,
  fallbackSignVerify: fallbackOk,
  fallbackReason: fallback.fallbackReason,
};

if (primary.alg !== keyApi.ALG_ED25519) {
  throw new Error(`esperava Ed25519 como algoritmo primário, veio ${primary.alg}`);
}
if (!primaryOk) throw new Error("assinatura Ed25519 não verificou");
if (primary.privateKey.extractable) throw new Error("chave privada Ed25519 deveria ser não-extraível");
if (fallback.alg !== keyApi.ALG_ECDSA_P256) {
  throw new Error(`fallback deveria ser ECDSA-P256, veio ${fallback.alg}`);
}
if (!fallbackOk) throw new Error("assinatura P-256 do fallback não verificou");
if (fallback.privateKey.extractable) throw new Error("chave privada P-256 deveria ser não-extraível");

console.log(JSON.stringify(result, null, 2));
