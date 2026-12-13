// Chaves de dispositivo do pareamento. O par é gerado no próprio navegador
// com WebCrypto e a chave privada NUNCA sai daqui como bytes: ela é criada com
// extractable:false e guardada como CryptoKey no IndexedDB (native.js). O
// servidor recebe só a chave pública (SPKI base64) e o algoritmo.
//
// Preferência: Ed25519 (Secure Curves). Chrome 137+ expõe Ed25519 no
// WebCrypto; versões anteriores caem automaticamente para ECDSA P-256, que
// também é suportada pelo daemon. O fallback fica registrado em `alg` e no
// campo `fallbackReason` do resultado do harness.
(function () {
  const PROTOCOL_LABEL = "localpass-nmh-v2";
  const ALG_ED25519 = "Ed25519";
  const ALG_ECDSA_P256 = "ECDSA-P256";

  function bytesToBase64(buf) {
    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let binary = "";
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
  }

  function base64ToBytes(value) {
    const binary = atob(String(value || ""));
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  }

  // Material assinado: versão do protocolo + nonce da sessão. Mudar o esquema
  // (v1 HMAC -> v2 assinatura) invalida provas antigas sem ambiguidade.
  function challengeMessage(nonce) {
    return new TextEncoder().encode(`${PROTOCOL_LABEL}\n${nonce}`);
  }

  async function generateSigningKey(subtleApi) {
    const api = subtleApi || crypto.subtle;
    let edError = null;
    if (api && typeof api.generateKey === "function") {
      try {
        const pair = await api.generateKey({ name: ALG_ED25519 }, false, ["sign", "verify"]);
        const spki = await api.exportKey("spki", pair.publicKey);
        return {
          alg: ALG_ED25519,
          privateKey: pair.privateKey,
          publicKeyB64: bytesToBase64(spki),
          fallbackReason: "",
        };
      } catch (e) {
        edError = e;
      }
    }
    try {
      const pair = await api.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
        "sign",
        "verify",
      ]);
      const spki = await api.exportKey("spki", pair.publicKey);
      return {
        alg: ALG_ECDSA_P256,
        privateKey: pair.privateKey,
        publicKeyB64: bytesToBase64(spki),
        fallbackReason: edError ? String(edError.message || edError) : "",
      };
    } catch (e) {
      throw new Error(
        `WebCrypto sem Ed25519 nem ECDSA P-256: ${e?.message || e}${edError ? ` / Ed25519: ${edError.message || edError}` : ""}`
      );
    }
  }

  async function signChallenge(privateKey, nonce) {
    if (!privateKey) throw new Error("chave privada do dispositivo ausente");
    const name = privateKey.algorithm?.name || "";
    const msg = challengeMessage(nonce);
    let signature;
    if (name === ALG_ED25519) {
      signature = await crypto.subtle.sign({ name: ALG_ED25519 }, privateKey, msg);
    } else if (name === "ECDSA") {
      signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, msg);
    } else {
      throw new Error(`algoritmo de chave do dispositivo não suportado: ${name || "desconhecido"}`);
    }
    return bytesToBase64(signature);
  }

  globalThis.LPDeviceKey = {
    PROTOCOL_LABEL,
    ALG_ED25519,
    ALG_ECDSA_P256,
    bytesToBase64,
    base64ToBytes,
    challengeMessage,
    generateSigningKey,
    signChallenge,
  };
})();
