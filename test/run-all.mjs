// key-management vectors: persistence, permissions, rotation, roundtrip
import {
  issueReceipt, verifyReceipt, verifyChain, matchFingerprint, newKeypair,
  saveIssuerKey, loadIssuerKey, keyId, sha256b64, canonicalize, digestPayload,
} from '../src/index.mjs';
import { buildVectors } from '../vectors/vectors.mjs';
import { mkdtempSync, existsSync, statSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const extra = [];
const kp = newKeypair();
const dir = mkdtempSync(join(tmpdir(), 'mr-keys-'));

// K1: save returns stable keyId, files exist (fresh dir inside run() to avoid
// ordering coupling with K5 rotation on the shared dir)
extra.push({
  name: 'K1-save-issuer-key', expect: 'PASS',
  run: () => {
    const kpA = newKeypair();
    const dirA = mkdtempSync(join(tmpdir(), 'mr-k1-'));
    const s = saveIssuerKey(dirA, kpA);
    return s.keyId === keyId(kpA.publicKey)
      && existsSync(s.privateKeyPath) && existsSync(s.publicKeyPath);
  },
});

// K2: private key file mode 600
extra.push({
  name: 'K2-private-key-mode-600', expect: 'PASS',
  run: () => {
    const kpB = newKeypair();
    const dirB = mkdtempSync(join(tmpdir(), 'mr-k2-'));
    const s = saveIssuerKey(dirB, kpB);
    return (statSync(s.privateKeyPath).mode & 0o777) === 0o600;
  },
});

// K3: silent overwrite refused
extra.push({
  name: 'K3-overwrite-refused', expect: 'PASS',
  run: () => {
    const kpC = newKeypair();
    const dirC = mkdtempSync(join(tmpdir(), 'mr-k3-'));
    saveIssuerKey(dirC, kpC);
    try { saveIssuerKey(dirC, kpC); return false; } catch { return true; }
  },
});

// K4: roundtrip — receipt issued with loaded key verifies with loaded pubkey
saveIssuerKey(dir, kp); // seed shared dir (K5 rotation below then retires it)
const loaded = loadIssuerKey(dir);
const r = issueReceipt({
  provider: 'openai', endpoint: 'https://api.example/v1', request: { q: 1 },
  response: { a: 1 }, modelClaim: 'gpt-4o-2024-11-20', privateKey: loaded.privateKey,
});
extra.push({
  name: 'K4-key-roundtrip-verify', expect: 'PASS',
  run: () => verifyReceipt(r, loaded.publicKey).ok === true,
});

// K5: rotation — new key saved with rotate, old key retired, load returns new
const kp2 = newKeypair();
saveIssuerKey(dir, kp2, { rotate: true });
const loaded2 = loadIssuerKey(dir);
extra.push({
  name: 'K5-rotation-loads-new-key', expect: 'PASS',
  run: () => loaded2.keyId === keyId(kp2.publicKey)
    && loaded2.keyId !== loaded.keyId
    && readdirSync(dir).some((f) => f.startsWith('retired-')),
});

// K6: old-key receipt still verifiable against old public key (history intact)
extra.push({
  name: 'K6-old-key-receipt-verifiable', expect: 'PASS',
  run: () => verifyReceipt(r, kp.publicKey).ok === true,
});

const built = buildVectors({
  issueReceipt, verifyReceipt, verifyChain, matchFingerprint,
  newKeypair, sha256b64, canonicalize, digestPayload,
});
const all = [...built.vectors, ...extra];

let pass = 0;
const failures = [];
for (const v of all) {
  let result = false, err = null;
  try { result = v.run(); } catch (e) { err = e.message; }
  const ok = result === true;
  if (ok) pass++;
  else failures.push(`${v.name}${err ? ` (${err})` : ''}`);
  console.log(`${ok ? '✓' : '✗'} ${v.name} [expect=${v.expect} got=${result === true ? 'PASS' : result === false ? 'FAIL' : String(result)}]`);
}
console.log(`\n${pass}/${all.length} vectors pass (incl. ${extra.length} key-management)`);
if (failures.length) { console.log('FAILURES:\n' + failures.join('\n')); process.exit(1); }
