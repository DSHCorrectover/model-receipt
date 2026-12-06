// @correctover/model-receipt v0.2.0
// Agent-side signed model response receipts.
//
// Philosophy (inherited from CCS v0.1): signatures protect falsifiability,
// not bytes. A receipt proves (a) what the provider CLAIMED about the model,
// (b) what bytes came back, (c) that neither was silently altered after the
// fact. It does NOT prove the claim is true — that requires multi-source
// fingerprint comparison against a known-model fingerprint library.
//
// Zero runtime dependencies. Node >= 18 (node:crypto Ed25519).

import {
  createHash, createPrivateKey, createPublicKey, generateKeyPairSync,
  sign, verify, randomBytes,
} from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const RECEIPT_VERSION = '0.2.0';
const REQUIRED_FIELDS = [
  'receipt_version', 'nonce', 'timestamp', 'provider', 'endpoint',
  'request_digest', 'response_digest', 'model_claim',
  'fingerprint', 'prev_receipt_hash',
];

// ---------- canonical encoding ----------

/** Deterministic JSON: keys sorted recursively, no whitespace. */
export function canonicalize(obj) {
  const seen = new WeakSet();
  const walk = (o) => {
    if (o === null || typeof o !== 'object') return JSON.stringify(o);
    if (typeof o === 'bigint') return JSON.stringify(o.toString());
    if (typeof o === 'number' && !Number.isFinite(o)) return 'null';
    if (seen.has(o)) throw new TypeError('circular-reference');
    seen.add(o);
    try {
      if (Array.isArray(o)) return '[' + o.map(walk).join(',') + ']';
      const keys = Object.keys(o).sort();
      return '{' + keys.map((k) => JSON.stringify(k) + ':' + walk(o[k])).join(',') + '}';
    } finally {
      seen.delete(o);
    }
  };
  return walk(obj);
}

export function sha256b64(str) {
  return createHash('sha256').update(str, 'utf8').digest('base64');
}

export function digestPayload(payload) {
  return sha256b64(canonicalize(payload));
}

// ---------- signing ----------

/**
 * Build a signed receipt for one model call.
 * @param {object} p
 * @param {string} p.provider          e.g. "openai"
 * @param {string} p.endpoint          e.g. "https://api.openai.com/v1/chat/completions"
 * @param {object|string} p.request    raw request (stored as digest only)
 * @param {object|string} p.response   raw response (stored as digest only)
 * @param {string} p.modelClaim        provider-selfreported model id, e.g. "gpt-4o-2024-11-20"
 * @param {object} [p.fingerprint]     measurable side-evidence: {response_len, token_estimate, latency_ms, finish_reason, ...}
 * @param {string} [p.prevReceiptHash] base64 digest of previous receipt (chain)
 * @param {object} p.privateKey        node:crypto ed25519 private key object
 */
export function issueReceipt(p) {
  for (const k of ['provider', 'endpoint', 'modelClaim']) {
    if (!p[k]) throw new Error(`issueReceipt: missing ${k}`);
  }
  const body = {
    receipt_version: RECEIPT_VERSION,
    nonce: randomBytes(16).toString('base64'),
    timestamp: p.timestamp ?? new Date().toISOString(),
    provider: p.provider,
    endpoint: p.endpoint,
    request_digest: digestPayload(p.request ?? null),
    response_digest: digestPayload(p.response ?? null),
    model_claim: p.modelClaim,
    fingerprint: p.fingerprint ?? {},
    prev_receipt_hash: p.prevReceiptHash ?? null,
  };
  const sigInput = Buffer.from(canonicalize(body), 'utf8');
  const signature = sign(null, sigInput, p.privateKey).toString('base64');
  return { ...body, signature };
}

// ---------- verification ----------

/**
 * Verify one receipt against the signer's public key.
 * @returns {{ok: boolean, reason?: string, checked: string[]}}
 */
export function verifyReceipt(receipt, publicKey, opts = {}) {
  const checked = ['schema'];
  if (receipt === null || typeof receipt !== 'object') {
    return { ok: false, reason: 'not-an-object', checked };
  }
  for (const f of REQUIRED_FIELDS) {
    if (!(f in receipt)) return { ok: false, reason: `missing-field:${f}`, checked };
  }
  if (receipt.receipt_version !== RECEIPT_VERSION) {
    return { ok: false, reason: 'version-mismatch', checked };
  }
  // timestamp sanity (unless caller disables, e.g. for historical vectors)
  if (!opts.skipTimeCheck) {
    checked.push('timestamp');
    const ts = Date.parse(receipt.timestamp);
    if (Number.isNaN(ts)) return { ok: false, reason: 'bad-timestamp', checked };
    const skew = Date.now() - ts;
    if (skew < -120000) return { ok: false, reason: 'future-timestamp', checked };
    if (skew > 365 * 24 * 3600 * 1000) return { ok: false, reason: 'stale-timestamp', checked };
  }
  checked.push('signature');
  if (typeof receipt.signature !== 'string' || receipt.signature.length === 0) {
    return { ok: false, reason: 'missing-signature', checked };
  }
  const { signature, ...body } = receipt;
  const sigInput = Buffer.from(canonicalize(body), 'utf8');
  let sigBuf;
  try {
    sigBuf = Buffer.from(signature, 'base64');
  } catch {
    return { ok: false, reason: 'sig-not-base64', checked };
  }
  let sigOk = false;
  try {
    sigOk = verify(null, sigInput, publicKey, sigBuf);
  } catch {
    // wrong key type (e.g. RSA key passed as ed25519), malformed key object
    return { ok: false, reason: 'key-error', checked };
  }
  if (!sigOk) return { ok: false, reason: 'signature-invalid', checked };
  return { ok: true, checked };
}

/**
 * Verify a chained sequence of receipts (head → tail order).
 * Checks: each receipt's signature, and prev_receipt_hash linkage.
 * @returns {{ok: boolean, broken_at?: number, reason?: string}}
 */
export function verifyChain(receipts, publicKey) {
  if (!Array.isArray(receipts) || receipts.length === 0) {
    return { ok: false, reason: 'empty-chain' };
  }
  const seenNonces = new Set();
  for (let i = 0; i < receipts.length; i++) {
    const r = verifyReceipt(receipts[i], publicKey);
    if (!r.ok) return { ok: false, broken_at: i, reason: r.reason };
    if (seenNonces.has(receipts[i].nonce)) {
      return { ok: false, broken_at: i, reason: 'replayed-nonce' };
    }
    seenNonces.add(receipts[i].nonce);
    if (i > 0) {
      const { signature, ...prevBody } = receipts[i - 1];
      const expect = sha256b64(canonicalize(prevBody));
      if (receipts[i].prev_receipt_hash !== expect) {
        return { ok: false, broken_at: i, reason: 'chain-link-broken' };
      }
    } else if (receipts[0].prev_receipt_hash !== null) {
      return { ok: false, broken_at: 0, reason: 'genesis-not-null' };
    }
  }
  return { ok: true };
}

/**
 * Fingerprint comparison against a known-model library (the routing-layer
 * audit step). The receipt alone cannot prove model_claim is true; matching
 * measurable side-evidence against independent references narrows it.
 * @param {object} fingerprint  receipt fingerprint block
 * @param {object} reference    reference fingerprint for the claimed model
 * @param {object} [tol]        tolerance config
 * @returns {{match: boolean, mismatches: string[]}}
 */
export function matchFingerprint(fingerprint, reference, tol = {}) {
  const lenTol = tol.lengthRatio ?? 0.10; // ±10% on length-type metrics
  const mismatches = [];
  for (const key of Object.keys(reference)) {
    const ref = reference[key];
    const got = fingerprint?.[key];
    if (typeof ref === 'number' && typeof got === 'number') {
      if (Math.abs(got - ref) > Math.abs(ref) * lenTol) mismatches.push(key);
    } else if (got !== ref) {
      mismatches.push(key);
    }
  }
  return { match: mismatches.length === 0, mismatches };
}

/** Convenience: generate an ed25519 keypair for tests / local issuance. */
export function newKeypair() {
  return generateKeyPairSync('ed25519');
}

// ---------- issuer key management ----------

/** Public key id = SHA-256 of the PEM-encoded public key (first 16 bytes, base64url). */
export function keyId(publicKey) {
  const pem = publicKey.export({ type: 'spki', format: 'pem' });
  return createHash('sha256').update(pem).digest('base64url').slice(0, 22);
}

/**
 * Persist an issuer keypair to a directory (PEM files, mode 600).
 * Refuses to overwrite an existing key silently — pass { rotate: true } to
 * move the current key to key.<oldkeyid>.pem first (rotation with history).
 */
export function saveIssuerKey(dir, keypair, opts = {}) {
  fs.mkdirSync(dir, { recursive: true });
  const id = keyId(keypair.publicKey);
  const privPath = path.join(dir, `issuer-${id}.pem`);
  const pubPath = path.join(dir, `issuer-${id}.pub.pem`);
  if (fs.existsSync(privPath) && !opts.rotate) {
    throw new Error(`issuer key ${id} already exists; pass { rotate: true } to rotate`);
  }
  if (opts.rotate) {
    const previous = listIssuerKeys(dir);
    for (const k of previous) {
      if (k.id !== id) fs.renameSync(k.privateKeyPath, path.join(dir, `retired-${k.id}.pem`));
    }
  }
  fs.writeFileSync(privPath, keypair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(pubPath, keypair.publicKey.export({ type: 'spki', format: 'pem' }), { mode: 0o644 });
  return { keyId: id, privateKeyPath: privPath, publicKeyPath: pubPath };
}

/** Load the active issuer keypair from a directory (highest-mtime non-retired key). */
export function loadIssuerKey(dir) {
  const keys = listIssuerKeys(dir);
  if (keys.length === 0) throw new Error(`no issuer key in ${dir}; call saveIssuerKey first`);
  const latest = keys[keys.length - 1];
  return {
    keyId: latest.id,
    privateKey: createPrivateKey(fs.readFileSync(latest.privateKeyPath)),
    publicKey: createPublicKey(fs.readFileSync(latest.publicKeyPath)),
  };
}

function listIssuerKeys(dir) {
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir)
    .filter((f) => /^issuer-[A-Za-z0-9_-]{22}\.pem$/.test(f))
    .map((f) => ({
      id: f.slice(7, 29),
      privateKeyPath: path.join(dir, f),
      publicKeyPath: path.join(dir, f.replace(/\.pem$/, '.pub.pem')),
      mtime: fs.statSync(path.join(dir, f)).mtimeMs,
    }))
    .sort((a, b) => a.mtime - b.mtime);
}
