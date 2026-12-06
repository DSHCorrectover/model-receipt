// mutation-check.mjs — prove the suite pins production contracts, not its own construction.
// 4 mutations, each must turn its dependent vectors RED:
//   M1 signature verification disabled  -> crypto/tamper vectors red
//   M2 chain link check disabled        -> chain-structure vectors red
//   M3 replayed-nonce check disabled    -> replay vector red
//   M4 canonicalize -> nondeterministic JSON.stringify -> digest determinism vectors red
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));

const MUTATIONS = [
  {
    id: 'M1-signature-disabled',
    sub: [['sigOk = verify(null, sigInput, publicKey, sigBuf);', 'sigOk = true;']],
    expectSurviveRange: [30, 35],
  },
  {
    id: 'M2-chain-link-disabled',
    sub: [['if (receipts[i].prev_receipt_hash !== expect) {', 'if (false) {']],
    expectSurviveRange: [38, 39],
  },
  {
    id: 'M3-replay-check-disabled',
    sub: [['if (seenNonces.has(receipts[i].nonce)) {', 'if (false) {']],
    expectSurviveRange: [38, 39],
  },
  {
    id: 'M4-nondeterministic-serialize',
    sub: [['const keys = Object.keys(o).sort();', 'const keys = Object.keys(o);']],
    expectSurviveRange: [36, 38],
  },
];

function runInCopy(mut) {
  const tmp = mkdtempSync(join(tmpdir(), 'mr-mut-'));
  mkdirSync(join(tmp, 'src'), { recursive: true });
  mkdirSync(join(tmp, 'test'), { recursive: true });
  mkdirSync(join(tmp, 'vectors'), { recursive: true });
  writeFileSync(join(tmp, 'package.json'), readFileSync(join(root, 'package.json')));
  let src = readFileSync(join(root, 'src', 'index.mjs'), 'utf8');
  for (const [from, to] of mut.sub) {
    if (!src.includes(from)) { rmSync(tmp, { recursive: true, force: true }); return { applied: false }; }
    src = src.replace(from, to);
  }
  writeFileSync(join(tmp, 'src', 'index.mjs'), src);
  writeFileSync(join(tmp, 'test', 'run-tests.mjs'), readFileSync(join(root, 'test', 'run-tests.mjs')));
  writeFileSync(join(tmp, 'vectors', 'vectors.mjs'), readFileSync(join(root, 'vectors', 'vectors.mjs')));
  let stdout = '';
  try {
    stdout = execFileSync('node', ['test/run-tests.mjs'], { cwd: tmp, encoding: 'utf8' });
  } catch (e) { stdout = e.stdout; }
  rmSync(tmp, { recursive: true, force: true });
  const m = stdout.match(/(\d+)\/(\d+) vectors pass/);
  return { applied: true, passed: m ? Number(m[1]) : 0, total: m ? Number(m[2]) : 1, stdout };
}

let allOk = true;
for (const mut of MUTATIONS) {
  const r = runInCopy(mut);
  if (!r.applied) { console.log(`✗ ${mut.id}: mutation anchor not found — suite or src drifted`); allOk = false; continue; }
  const inRange = r.passed >= mut.expectSurviveRange[0] && r.passed <= mut.expectSurviveRange[1];
  const ok = inRange && r.passed < r.total;
  console.log(`${ok ? '✓' : '✗'} ${mut.id}: ${r.passed}/${r.total} survive (expected ${mut.expectSurviveRange[0]}-${mut.expectSurviveRange[1]} red)`);
  if (!ok) { allOk = false; console.log(r.stdout.split('\n').filter(l => l.startsWith('✗')).join('\n')); }
}
console.log(allOk ? '\nMUTATION MATRIX: all 4 mutations RED — suite pins production contracts.' : '\nMUTATION MATRIX: FAILURE — decorative tests detected.');
process.exit(allOk ? 0 : 1);
