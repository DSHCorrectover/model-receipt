// Test vectors for @correctover/model-receipt v0.2.0
// 16 vectors: benign (4) + tamper (6) + chain attacks (3) + fingerprint/routing (3)
// Each vector declares expect: PASS | FAIL and the reason family it exercises.

import { canonicalize, digestPayload } from '../src/index.mjs';
import { generateKeyPairSync } from 'node:crypto';

export function buildVectors({ issueReceipt, verifyReceipt, verifyChain, matchFingerprint, newKeypair, sha256b64 }) {
  const { privateKey, publicKey } = newKeypair();
  const base = (over = {}) => ({
    provider: 'openai',
    endpoint: 'https://api.openai.com/v1/chat/completions',
    request: { model: 'gpt-4o', messages: [{ role: 'user', content: 'ping' }] },
    response: { id: 'x1', choices: [{ message: { content: 'pong' } }] },
    modelClaim: 'gpt-4o-2024-11-20',
    fingerprint: { response_len: 42, token_estimate: 11, latency_ms: 830, finish_reason: 'stop' },
    privateKey,
    ...over,
  });

  const vectors = [];

  // ---------- BENIGN ----------
  const benign1 = issueReceipt(base());
  vectors.push({
    name: '01-benign-single-receipt', expect: 'PASS',
    run: () => verifyReceipt(benign1, publicKey).ok,
  });

  const mkChain = () => {
    const chain = [];
    let prevHash = null;
    for (let i = 1; i <= 3; i++) {
      const r = issueReceipt(base({ response: { id: `x${i}`, choices: [{ message: { content: `pong${i}` } }] }, prevReceiptHash: prevHash }));
      const { signature, ...body } = r;
      prevHash = sha256b64(canonicalize(body));
      chain.push(r);
    }
    return chain;
  };
  const benignChain = mkChain();
  vectors.push({
    name: '02-benign-chain-of-3', expect: 'PASS',
    run: () => verifyChain(benignChain, publicKey).ok,
  });

  vectors.push({
    name: '03-benign-deterministic-digest', expect: 'PASS',
    run: () => {
      const a = digestPayload({ z: 1, a: [2, 3] });
      const b = digestPayload({ a: [2, 3], z: 1 });
      return a === b && digestPayload({ a: [2, 4] }) !== a;
    },
  });

  vectors.push({
    name: '04-benign-request-digest-hides-plaintext', expect: 'PASS',
    run: () => {
      const r = issueReceipt(base());
      const raw = JSON.stringify(r);
      return !raw.includes('ping') && !raw.includes('"user"');
    },
  });

  // ---------- TAMPER (single receipt) ----------
  const tampers = [
    ['05-tamper-response', (r) => { r.response_digest = digestPayload({ id: 'evil' }); return r; }, 'signature-invalid'],
    ['06-tamper-model-claim', (r) => { r.model_claim = 'gpt-4o-mini-2024-07-18'; return r; }, 'signature-invalid'],
    ['07-tamper-timestamp', (r) => { r.timestamp = '2030-01-01T00:00:00.000Z'; return r; }, 'signature-invalid'],
    ['08-tamper-fingerprint', (r) => { r.fingerprint.token_estimate = 9999; return r; }, 'signature-invalid'],
    ['09-tamper-request-digest', (r) => { r.request_digest = 'AAAA'; return r; }, 'signature-invalid'],
    ['10-tamper-endpoint-swap', (r) => { r.endpoint = 'https://evil.example/v1/chat'; return r; }, 'signature-invalid'],
  ];
  for (const [name, mut] of tampers) {
    vectors.push({
      name, expect: 'FAIL',
      run: () => verifyReceipt(mut(structuredClone(benign1)), publicKey).ok === false,
    });
  }

  // wrong key + truncated sig
  const other = newKeypair();
  vectors.push({
    name: '11-wrong-key-signature', expect: 'FAIL',
    run: () => verifyReceipt(benign1, other.publicKey).ok === false,
  });
  vectors.push({
    name: '12-truncated-signature', expect: 'FAIL',
    run: () => verifyReceipt({ ...structuredClone(benign1), signature: benign1.signature.slice(0, 40) }, publicKey).ok === false,
  });

  // ---------- CHAIN ATTACKS ----------
  vectors.push({
    name: '13-chain-delete-middle', expect: 'FAIL',
    run: () => verifyChain([benignChain[0], benignChain[2]], publicKey).ok === false,
  });
  vectors.push({
    name: '14-chain-reorder', expect: 'FAIL',
    run: () => verifyChain([benignChain[1], benignChain[0], benignChain[2]], publicKey).ok === false,
  });
  vectors.push({
    name: '15-replayed-nonce', expect: 'FAIL',
    run: () => {
      // same receipt inserted twice: nonce check must fire at the duplicate
      // position, before link validation would
      const chain = [benignChain[0], benignChain[1], structuredClone(benignChain[1]), benignChain[2]];
      const res = verifyChain(chain, publicKey);
      return res.ok === false && res.reason === 'replayed-nonce';
    },
  });

  // ---------- FINGERPRINT / ROUTING AUDIT ----------
  const refGpt4o = { response_len: 42, token_estimate: 11, finish_reason: 'stop' };
  vectors.push({
    name: '16-fingerprint-match-claimed-model', expect: 'PASS',
    run: () => matchFingerprint(benign1.fingerprint, refGpt4o).match === true,
  });
  vectors.push({
    name: '17-fingerprint-mismatch-flags-downgrade', expect: 'FAIL',
    run: () => {
      const mini = { ...refGpt4o, token_estimate: 5, response_len: 18 };
      return matchFingerprint(mini, refGpt4o).match === false;
    },
  });
  vectors.push({
    name: '18-fingerprint-mismatch-lists-keys', expect: 'PASS',
    run: () => {
      const m = matchFingerprint({ response_len: 18, token_estimate: 5, finish_reason: 'stop' }, refGpt4o);
      return m.match === false && m.mismatches.includes('response_len') && m.mismatches.includes('token_estimate') && !m.mismatches.includes('finish_reason');
    },
  });

  // ---------- CRYPTO BOUNDARY (19-22) ----------
  vectors.push({
    name: '19-rsa-key-as-ecdsa-verifier', expect: 'FAIL',
    run: () => {
      // wrong key TYPE must FAIL cleanly, not crash
      return verifyReceipt(benign1, generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey).ok === false;
    },
  });
  vectors.push({
    name: '20-null-signature', expect: 'FAIL',
    run: () => verifyReceipt({ ...structuredClone(benign1), signature: null }, publicKey).ok === false,
  });
  vectors.push({
    name: '21-malformed-public-key-object', expect: 'FAIL',
    run: () => verifyReceipt(benign1, { kty: 'garbage' }).ok === false,
  });
  vectors.push({
    name: '22-tamper-nonce', expect: 'FAIL',
    run: () => verifyReceipt({ ...structuredClone(benign1), nonce: 'AAAA' }, publicKey).ok === false,
  });

  // ---------- SERIALIZATION / DIGEST BOUNDARY (23-26) ----------
  vectors.push({
    name: '23-canonicalize-deep-nesting-determinism', expect: 'PASS',
    run: () => {
      const deep = { z: { y: { x: [1, { b: 2, a: 3 }] } } };
      return digestPayload(deep) === digestPayload({ z: { y: { x: [1, { a: 3, b: 2 }] } } });
    },
  });
  vectors.push({
    name: '24-canonicalize-unicode-stability', expect: 'PASS',
    run: () => {
      const d1 = digestPayload({ s: '零', t: '🎉' });
      const d2 = digestPayload({ t: '🎉', s: '零' });
      return d1 === d2 && d1 !== digestPayload({ s: '零' });
    },
  });
  vectors.push({
    name: '25-circular-reference-rejected', expect: 'PASS',
    run: () => {
      const cyc = { a: 1 }; cyc.self = cyc;
      try { digestPayload(cyc); return false; } catch (e) { return e.message.includes('circular'); }
    },
  });
  vectors.push({
    name: '26-issue-receipt-circular-request-throws', expect: 'PASS',
    run: () => {
      const cyc = { q: 'x' }; cyc.self = cyc;
      try { issueReceipt(base({ request: cyc })); return false; } catch { return true; }
    },
  });

  // ---------- INPUT BOUNDARY (27-30) ----------
  vectors.push({
    name: '27-verify-null-receipt', expect: 'FAIL',
    run: () => verifyReceipt(null, publicKey).ok === false,
  });
  vectors.push({
    name: '28-verify-non-object-receipt', expect: 'FAIL',
    run: () => verifyReceipt('receipt', publicKey).ok === false,
  });
  vectors.push({
    name: '29-chain-empty', expect: 'FAIL',
    run: () => verifyChain([], publicKey).ok === false,
  });
  vectors.push({
    name: '30-chain-null-element', expect: 'FAIL',
    run: () => verifyChain([benignChain[0], null], publicKey).ok === false,
  });

  // ---------- REPLAY / CHAIN STRUCTURE (31-33) ----------
  vectors.push({
    name: '31-self-referential-chain-link', expect: 'FAIL',
    run: () => {
      const { signature, ...body } = benignChain[0];
      const self = { ...structuredClone(benignChain[0]), prev_receipt_hash: sha256b64(canonicalize(body)) };
      return verifyChain([self], publicKey).ok === false;
    },
  });
  vectors.push({
    name: '32-chain-genesis-nonnull', expect: 'FAIL',
    run: () => verifyChain([{ ...benignChain[0], prev_receipt_hash: 'AAAA' }], publicKey).ok === false,
  });
  vectors.push({
    name: '33-large-chain-20-verifies', expect: 'PASS',
    run: () => {
      const chain = [];
      let prev = null;
      for (let i = 0; i < 20; i++) {
        const r = issueReceipt(base({ response: { n: i }, prevReceiptHash: prev }));
        const { signature, ...b } = r;
        prev = sha256b64(canonicalize(b));
        chain.push(r);
      }
      return verifyChain(chain, publicKey).ok === true;
    },
  });

  // ---------- FINGERPRINT BOUNDARY (34-36) ----------
  vectors.push({
    name: '34-fingerprint-missing-keys-mismatch', expect: 'FAIL',
    run: () => matchFingerprint({}, refGpt4o).match === false,
  });
  vectors.push({
    name: '35-fingerprint-type-confusion', expect: 'FAIL',
    run: () => matchFingerprint({ response_len: '42', token_estimate: 11, finish_reason: 'stop' }, refGpt4o).match === false,
  });
  vectors.push({
    name: '36-fingerprint-empty-reference-matches', expect: 'PASS',
    run: () => matchFingerprint({ anything: 1 }, {}).match === true,
  });

  // ---------- TIME BOUNDARY (37-40) ----------
  vectors.push({
    name: '37-timestamp-exact-minus-119s-passes', expect: 'PASS',
    run: () => {
      // issuer-signed receipt with valid clock skew must verify (re-signed, not tampered)
      const ts = new Date(Date.now() - 119000).toISOString();
      const r = issueReceipt(base({ timestamp: ts }));
      return verifyReceipt(r, publicKey).ok === true;
    },
  });
  vectors.push({
    name: '38-timestamp-future-121s-blocked', expect: 'FAIL',
    run: () => {
      const ts = new Date(Date.now() + 121000).toISOString();
      // time check precedes signature check: reason must be the time contract itself
      const r = verifyReceipt({ ...structuredClone(benign1), timestamp: ts }, publicKey);
      return r.ok === false && r.reason === 'future-timestamp';
    },
  });
  vectors.push({
    name: '39-timestamp-stale-over-1y-blocked', expect: 'FAIL',
    run: () => {
      const ts = new Date(Date.now() - 370 * 24 * 3600 * 1000).toISOString();
      return verifyReceipt({ ...structuredClone(benign1), timestamp: ts }, publicKey).ok === false;
    },
  });
  vectors.push({
    name: '40-timestamp-garbage-blocked', expect: 'FAIL',
    run: () => verifyReceipt({ ...structuredClone(benign1), timestamp: 'not-a-date' }, publicKey).ok === false,
  });

  return { vectors, publicKey, privateKey };
}
