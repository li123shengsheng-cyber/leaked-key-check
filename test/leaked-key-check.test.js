'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { check, formatReport, scanText } = require('../src/index');

const ROOT = path.join(__dirname, '..');
const FAKE_ETH = '0x' + 'deadbeef'.repeat(8);

function tmpDir(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lkc-'));
  for (const [name, content] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, name), content);
  }
  return dir;
}

test('healthy example scores 100 CLEAN', () => {
  const r = check(path.join(ROOT, 'examples', 'healthy'));
  assert.strictEqual(r.score, 100);
  assert.strictEqual(r.verdict, 'CLEAN');
  assert.strictEqual(r.findings.length, 0);
});

test('broken example is EXPOSED with all five rules firing', () => {
  const r = check(path.join(ROOT, 'examples', 'broken'));
  assert.strictEqual(r.verdict, 'EXPOSED');
  assert.strictEqual(r.score, 0);
  const rules = new Set(r.findings.map(f => f.rule));
  for (const rule of ['WK-01', 'WK-02', 'WK-03', 'WK-04', 'WK-05']) {
    assert.ok(rules.has(rule), `expected ${rule} to fire`);
  }
});

test('report never prints the secret value, only its fingerprint', () => {
  const dir = tmpDir({ 'a.txt': `privateKey: "${FAKE_ETH}"\n` });
  const r = check(dir);
  const report = formatReport(r) + JSON.stringify(r);
  assert.ok(!report.includes(FAKE_ETH), 'secret value leaked into report');
  assert.ok(!report.includes('deadbeef'), 'secret fragment leaked into report');
  assert.match(report, /fp:[0-9a-f]{8}/);
});

test('public wallet addresses are NOT flagged', () => {
  const out = [];
  scanText('eth: 0x1621ff1e88c39f4d99faa78adcc7d09f6b695e86\nsol: 4Morii9NjDsp1e5MaRpXdc4D1bH7dn3xM5SrZBuij3Sw\n', 'x.txt', out);
  assert.strictEqual(out.length, 0);
});

test('known public test vectors are NOT flagged', () => {
  const out = [];
  scanText('key: 0x' + '0'.repeat(64) + '\nkey: 0x' + '0'.repeat(63) + '1\n', 'x.txt', out);
  assert.strictEqual(out.length, 0);
});

test('BIP-39 canonical test mnemonic is NOT flagged', () => {
  const out = [];
  scanText('mnemonic: ' + 'abandon '.repeat(11) + 'about\n', 'x.txt', out);
  assert.strictEqual(out.length, 0);
});

test('bare 64-hex hash without key wording is NOT flagged', () => {
  const out = [];
  scanText('sha256: ' + 'a'.repeat(64) + '\ncommit ' + 'b'.repeat(40) + '\n', 'x.txt', out);
  assert.strictEqual(out.length, 0);
});

test('bare 64-hex WITH key wording on the previous line is flagged WK-02', () => {
  const out = [];
  scanText('my private key is:\n' + 'c'.repeat(64) + '\n', 'x.txt', out);
  assert.strictEqual(out.length, 1);
  assert.strictEqual(out[0].rule, 'WK-02');
});

test('0x private key is flagged WK-01 exactly once (no WK-02 double count)', () => {
  const out = [];
  scanText(`privateKey: "${FAKE_ETH}"\n`, 'x.txt', out);
  assert.strictEqual(out.length, 1);
  assert.strictEqual(out[0].rule, 'WK-01');
});

test('seed phrase wording with 12 words is flagged WK-03', () => {
  const out = [];
  scanText('seed phrase: alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima\n', 'x.txt', out);
  assert.strictEqual(out.length, 1);
  assert.strictEqual(out[0].rule, 'WK-03');
});

test('seed wording with too few words is NOT flagged', () => {
  const out = [];
  scanText('my seed phrase is stored offline in a safe place\n', 'x.txt', out);
  assert.strictEqual(out.length, 0);
});

test('Solana byte-array secretKey is flagged WK-04', () => {
  const arr = Array.from({ length: 64 }, (_, i) => i).join(',');
  const out = [];
  scanText(`{ "secretKey": [${arr}] }\n`, 'x.txt', out);
  assert.strictEqual(out.length, 1);
  assert.strictEqual(out[0].rule, 'WK-04');
});

test('short byte array is NOT flagged', () => {
  const out = [];
  scanText('{ "secretKey": [1,2,3] }\n', 'x.txt', out);
  assert.strictEqual(out.length, 0);
});

test('scanning skips .git and node_modules', () => {
  const dir = tmpDir({});
  fs.mkdirSync(path.join(dir, '.git'));
  fs.mkdirSync(path.join(dir, 'node_modules'));
  fs.writeFileSync(path.join(dir, '.git', 'x.txt'), `privateKey: "${FAKE_ETH}"\n`);
  fs.writeFileSync(path.join(dir, 'node_modules', 'y.txt'), `privateKey: "${FAKE_ETH}"\n`);
  const r = check(dir);
  assert.strictEqual(r.score, 100);
});

test('a single WK-02 hit lands in REVIEW band', () => {
  const dir = tmpDir({ 'a.txt': 'private key: ' + 'd'.repeat(64) + '\n' });
  const r = check(dir);
  assert.strictEqual(r.score, 70);
  assert.strictEqual(r.verdict, 'REVIEW');
});

test('missing target throws a clear error', () => {
  assert.throws(() => check(path.join(ROOT, 'no-such-place')), /no such file or directory/);
});
