'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// leaked-key-check — scan files an AI agent can read (MCP configs, logs,
// chat transcripts, notes, repos) for leaked WALLET keys only.
// Generic secret scanners cannot tell a public wallet address (safe to
// share) from a private key (drains the wallet). This tool only recognises
// wallet-specific shapes, scores the scan 0-100, and NEVER prints a secret
// value: every hit is reported as file, line, rule and a short SHA-256
// fingerprint prefix, so a report is safe to paste anywhere.

const ETH_PRIV = /\b0x[0-9a-fA-F]{64}\b/g;
const RAW64 = /\b[0-9a-fA-F]{64}\b/g;
const KEY_CTX = /(private[_ ]?key|privkey|secret[_ ]?key|wallet|私钥)/i;
const SEED_CTX = /(mnemonic|seed phrase|recovery phrase|助记词|种子短语|恢复短语)/i;
const SOL_ARRAY = /"(?:secretKey|privateKey)"\s*:\s*\[(\s*\d{1,3}\s*,){40,}\s*\d{1,3}\s*\]/;
const XPRV = /\bxprv[0-9A-Za-z]{100,}\b/g;
const WIF = /\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b/g;
const WORD = /[a-z]{3,8}/g;

const DEDUCT = { 'WK-01': 40, 'WK-02': 30, 'WK-03': 40, 'WK-04': 40, 'WK-05': 30 };

const SKIP_DIRS = new Set(['.git', 'node_modules', '__pycache__', 'dist', 'coverage']);
const SKIP_EXT = new Set(['.png', '.jpg', '.jpeg', '.gif', '.webp', '.pdf', '.zip', '.gz', '.tgz', '.mp4', '.mp3', '.wav', '.woff', '.woff2', '.ico', '.lock']);
const MAX_BYTES = 1024 * 1024;

// Well-known public test vectors are not leaks. They are documented in
// BIP-39 / Hardhat / Foundry docs and control no real funds.
const TEST_VECTORS = new Set([
  '0x' + '0'.repeat(64),
  '0x' + '0'.repeat(63) + '1',
  '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80', // Hardhat account #0, public docs
]);
const TEST_MNEMONIC = 'abandon '.repeat(11) + 'about'; // canonical BIP-39 test vector

function fp(s) {
  return crypto.createHash('sha256').update(s).digest('hex').slice(0, 8);
}

function isTestMnemonic(text) {
  return text.toLowerCase().includes(TEST_MNEMONIC);
}

function scanLine(line, prevCtx, hits) {
  for (const m of line.matchAll(ETH_PRIV)) {
    if (TEST_VECTORS.has(m[0].toLowerCase())) continue;
    hits.push({ rule: 'WK-01', message: 'ethereum-style private key (0x + 64 hex)', fingerprint: fp(m[0]) });
  }
  const ctx = KEY_CTX.test(line) || prevCtx;
  if (ctx) {
    for (const m of line.matchAll(RAW64)) {
      if (line.slice(Math.max(0, m.index - 2), m.index) === '0x') continue; // already WK-01
      if (TEST_VECTORS.has('0x' + m[0].toLowerCase())) continue;
      hits.push({ rule: 'WK-02', message: 'raw 64-hex string next to key wording', fingerprint: fp(m[0]) });
    }
  }
  const seed = SEED_CTX.exec(line);
  if (seed && !isTestMnemonic(line)) {
    const tail = line.slice(seed.index + seed[0].length);
    const n = (tail.toLowerCase().match(WORD) || []).length;
    if (n >= 8) {
      hits.push({ rule: 'WK-03', message: `seed/mnemonic wording followed by ${n} words (possible phrase)`, fingerprint: fp(tail.trim()) });
    }
  }
  if (SOL_ARRAY.test(line)) {
    hits.push({ rule: 'WK-04', message: 'JSON byte-array secretKey (Solana-style)', fingerprint: fp(line.trim()) });
  }
  for (const m of line.matchAll(XPRV)) {
    hits.push({ rule: 'WK-05', message: 'extended private key (xprv...)', fingerprint: fp(m[0]) });
  }
  if (KEY_CTX.test(line)) {
    for (const m of line.matchAll(WIF)) {
      hits.push({ rule: 'WK-05', message: 'WIF-format private key next to key wording', fingerprint: fp(m[0]) });
    }
  }
  return KEY_CTX.test(line) || SEED_CTX.test(line);
}

function scanText(text, file, out) {
  const lines = text.split(/\r?\n/);
  let prevCtx = false;
  lines.forEach((line, i) => {
    const hits = [];
    const nextCtx = scanLine(line, prevCtx, hits);
    for (const h of hits) out.push({ file, line: i + 1, ...h });
    prevCtx = nextCtx;
  });
}

function collectFiles(target, out) {
  const stat = fs.statSync(target);
  if (stat.isFile()) { out.push(target); return; }
  if (!stat.isDirectory()) return;
  for (const entry of fs.readdirSync(target, { withFileTypes: true })) {
    const p = path.join(target, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) collectFiles(p, out);
    } else if (entry.isFile()) {
      if (SKIP_EXT.has(path.extname(entry.name).toLowerCase())) continue;
      try { if (fs.statSync(p).size <= MAX_BYTES) out.push(p); } catch { /* unreadable: skip */ }
    }
  }
}

function verdictFor(score) {
  if (score >= 90) return 'CLEAN';
  if (score >= 60) return 'REVIEW';
  return 'EXPOSED';
}

function check(target) {
  if (!fs.existsSync(target)) throw new Error(`no such file or directory: ${target}`);
  const files = [];
  collectFiles(target, files);
  const raw = [];
  for (const f of files) {
    let text;
    try { text = fs.readFileSync(f, 'utf8'); } catch { continue; }
    if (text.includes('\0')) continue; // binary
    scanText(text, f, raw);
  }
  const seen = new Set();
  const findings = [];
  for (const f of raw) {
    const key = `${f.file}:${f.line}:${f.rule}:${f.fingerprint}`;
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push(f);
  }
  let score = 100;
  for (const f of findings) score -= DEDUCT[f.rule] || 0;
  score = Math.max(0, score);
  return { target, filesScanned: files.length, score, verdict: verdictFor(score), findings };
}

function formatReport(r) {
  const lines = [];
  lines.push(`leaked-key-check: ${r.target}`);
  lines.push(`files scanned: ${r.filesScanned}`);
  for (const f of r.findings) {
    lines.push(`HIT ${f.rule} ${f.file}:${f.line} ${f.message} fp:${f.fingerprint}`);
  }
  lines.push(`score: ${r.score}/100  verdict: ${r.verdict}  hits: ${r.findings.length}`);
  lines.push('note: no secret values printed — fingerprints are sha256 prefixes only.');
  if (r.verdict === 'EXPOSED') lines.push('action: treat any real key found as compromised — move funds, rotate the key, then clean the file.');
  else if (r.verdict === 'REVIEW') lines.push('action: review each hit by hand — real key, or a labelled test/example value?');
  return lines.join('\n');
}

module.exports = { check, formatReport, scanText, verdictFor, TEST_VECTORS };
