// Owner grant signer for the Standard owner pages.
// Signs RFC 8785 bytes of {args_digest, device_id, expires_at, nonce, request_id}.
// The device verifies that signature with the key from `fintetherd enroll-owner-grant-key`.
// A password does not replace it.
//
// Locked sample (fintether-protocol owner_grant_signature_bytes):
// {"args_digest":"sha256:ab","device_id":"device","expires_at":5000,"nonce":"nonce","request_id":"req-1"}

const DB_NAME = "fintether-owner-grant";
const STORE = "key";

function hex(buffer) {
  return [...new Uint8Array(buffer)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

function canonicalApproval(fields) {
  return JSON.stringify({
    args_digest: fields.argsDigest,
    device_id: fields.deviceId,
    expires_at: fields.expiresAt,
    nonce: fields.nonce,
    request_id: fields.requestId,
  });
}

function canonicalGrantBody(clientId, deviceId, scope) {
  return JSON.stringify({
    client_id: clientId,
    device_id: deviceId,
    scope: scope.slice().sort(),
  });
}

function setStatus(text) {
  const node = document.getElementById("owner-grant-status");
  if (node) node.textContent = text;
}

function showKey(record) {
  const signer = document.getElementById("owner-grant-signer-id");
  const pub = document.getElementById("owner-grant-public-key");
  if (signer) signer.textContent = record.signerId;
  if (pub) pub.textContent = record.publicKeyHex;
}

function openDb() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => {
      request.result.createObjectStore(STORE);
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function idbGet(db, key) {
  return new Promise((resolve, reject) => {
    const request = db.transaction(STORE).objectStore(STORE).get(key);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function idbPut(db, key, value) {
  return new Promise((resolve, reject) => {
    const request = db.transaction(STORE, "readwrite").objectStore(STORE).put(value, key);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
  });
}

function idbDelete(db, key) {
  return new Promise((resolve, reject) => {
    const request = db.transaction(STORE, "readwrite").objectStore(STORE).delete(key);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
  });
}

async function generateKey() {
  if (!crypto.subtle || !crypto.subtle.generateKey) {
    throw new Error("This browser cannot sign an owner grant.");
  }
  let pair;
  try {
    pair = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign"]);
  } catch (_error) {
    throw new Error("This browser cannot sign an owner grant.");
  }
  const raw = await crypto.subtle.exportKey("raw", pair.publicKey);
  const publicKeyHex = hex(raw);
  return {
    privateKey: pair.privateKey,
    publicKeyHex,
    signerId: "owner-" + publicKeyHex.slice(0, 16),
  };
}

async function loadKey() {
  const db = await openDb();
  const stored = await idbGet(db, "current");
  if (stored && stored.privateKey && stored.publicKeyHex && stored.signerId) {
    return stored;
  }
  const created = await generateKey();
  await idbPut(db, "current", created);
  return created;
}

async function signBytes(record, text) {
  const signature = await crypto.subtle.sign(
    { name: "Ed25519" },
    record.privateKey,
    new TextEncoder().encode(text),
  );
  return hex(signature);
}

function ulid() {
  const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  let time = "";
  let stamp = Date.now();
  for (let i = 0; i < 10; i += 1) {
    time = alphabet[stamp % 32] + time;
    stamp = Math.floor(stamp / 32);
  }
  const bytes = new Uint8Array(10);
  crypto.getRandomValues(bytes);
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  let random = "";
  for (let i = 0; i < 16; i += 1) {
    random = alphabet[Number(value & 31n)] + random;
    value >>= 5n;
  }
  return time + random;
}

function nonce() {
  return hex(crypto.getRandomValues(new Uint8Array(16)));
}

async function sha256Label(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return "sha256:" + hex(digest);
}

function approvalFields(node) {
  const expiresAt = Number(node.dataset.expiresAt);
  if (!Number.isSafeInteger(expiresAt)) {
    throw new Error("This approval cannot be signed.");
  }
  return {
    argsDigest: node.dataset.argsDigest,
    deviceId: node.dataset.deviceId,
    expiresAt,
    nonce: node.dataset.nonce,
    requestId: node.dataset.requestId,
  };
}

async function postJson(path, csrf, body) {
  const response = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: {
      "content-type": "application/json",
      "x-csrf-token": csrf,
    },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    throw new Error("The gateway refused this signature (" + response.status + ").");
  }
  return response.json();
}

function bindApproval(node, holder) {
  const button = document.getElementById("owner-grant-approve");
  if (!button) return;
  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const fields = approvalFields(node);
      const signature = await signBytes(holder.record, canonicalApproval(fields));
      const saved = await postJson(node.dataset.action, node.dataset.csrf, {
        request_id: fields.requestId,
        args_digest: fields.argsDigest,
        decision: "approve",
        grant_signature: signature,
        signer_id: holder.record.signerId,
      });
      setStatus(saved.state === "approved" ? "Approved. The device checks this signature." : "Not approved.");
    } catch (error) {
      button.disabled = false;
      setStatus(error && error.message ? error.message : "The signature was not sent.");
    }
  });
}

function bindGrant(form, holder) {
  const button = document.getElementById("owner-grant-create-submit");
  if (!button) return;
  form.addEventListener("submit", (event) => event.preventDefault());
  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const clientId = form.client_id.value.trim();
      const deviceId = form.device_id.value;
      const scope = form.scope.value.trim().split(/\s+/).filter(Boolean);
      const lifetime = Number(document.getElementById("owner-grant-expiry").value);
      if (!clientId || !deviceId || scope.length === 0 || !Number.isSafeInteger(lifetime)) {
        throw new Error("Fill in the client, device, tools, and expiry.");
      }
      const requestId = ulid();
      const grantNonce = nonce();
      const expiresAt = Date.now() + lifetime;
      const argsDigest = await sha256Label(canonicalGrantBody(clientId, deviceId, scope));
      const signature = await signBytes(holder.record, canonicalApproval({
        argsDigest,
        deviceId,
        expiresAt,
        nonce: grantNonce,
        requestId,
      }));
      const saved = await postJson("/v1/grants", form.dataset.csrf, {
        client_id: clientId,
        device_ids: [deviceId],
        scope,
        request_id: requestId,
        args_digest: argsDigest,
        expires_at: expiresAt,
        nonce: grantNonce,
        grant_signature: signature,
        signer_id: holder.record.signerId,
      });
      setStatus(saved.grant_id ? "Grant stored. It expires at " + saved.expires_at + "." : "Grant was not stored.");
    } catch (error) {
      button.disabled = false;
      setStatus(error && error.message ? error.message : "The signature was not sent.");
    }
  });
}

async function replaceKey() {
  const db = await openDb();
  await idbDelete(db, "current");
  const created = await generateKey();
  await idbPut(db, "current", created);
  showKey(created);
  setStatus("New signing key. Enroll it on the device again. The previous key no longer matches.");
  return created;
}

async function main() {
  const approval = document.getElementById("owner-grant-sign");
  const grant = document.getElementById("owner-grant-create");
  if (!approval && !grant) return;
  const holder = { record: await loadKey() };
  showKey(holder.record);
  const replace = document.getElementById("owner-grant-replace");
  if (replace) {
    replace.addEventListener("click", () => {
      replace.disabled = true;
      replaceKey()
        .then((created) => {
          holder.record = created;
          replace.disabled = false;
        })
        .catch((error) => {
          replace.disabled = false;
          setStatus(error && error.message ? error.message : "The signing key was not replaced.");
        });
    });
  }
  if (approval) bindApproval(approval, holder);
  if (grant) bindGrant(grant, holder);
}

if (typeof document !== "undefined") {
  document.addEventListener("DOMContentLoaded", () => {
    main().catch((error) => {
      setStatus(error && error.message ? error.message : "Owner signing key unavailable.");
    });
  });
}
