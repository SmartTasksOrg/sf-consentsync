#!/usr/bin/env node
// sf-consentsync — Node port: LWW wins + fail-closed effective + signed audit chain.
'use strict';
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const GENESIS = '0'.repeat(64);
const hmacHex = (kHex, m) => crypto.createHmac('sha256', Buffer.from(kHex, 'hex')).update(Buffer.from(m, 'utf8')).digest('hex');
const sha256Hex = (s) => crypto.createHash('sha256').update(Buffer.from(s, 'utf8')).digest('hex');
const B = (s) => s === 'True';

function wins(aLam, aOrg, aHash, bLam, bOrg, bHash) {
  if (aLam !== bLam) return aLam > bLam ? 'A' : 'B';
  if (aOrg !== bOrg) return aOrg > bOrg ? 'A' : 'B';
  return aHash >= bHash ? 'A' : 'B';
}
function effective(present, revoked, level, expires, now, required) {
  if (!present) return ['0', 'unknown', 0];
  if (revoked) return ['0', 'revoked', 0];
  if (expires !== 0 && now >= expires) return ['0', 'expired', 0];
  if (level < required) return ['0', 'insufficient_level', level];
  return ['1', 'granted', level];
}

const tsv = fs.readFileSync(path.join(__dirname, '..', 'conformance', 'vectors.tsv'), 'utf8');
let pass = 0, fail = 0, prev = GENESIS;
for (const line of tsv.split('\n')) {
  if (!line || line.startsWith('#')) continue;
  const f = line.split('\t');
  if (f[0] === 'WINS') {
    const w = wins(Number(f[1]), f[2], f[3], Number(f[4]), f[5], f[6]);
    if (w === f[8]) pass++; else { fail++; console.error(`WINS FAIL want=${f[8]} got=${w}`); }
  } else if (f[0] === 'EFFECTIVE') {
    const [ok, reason, lvl] = effective(B(f[1]), B(f[2]), Number(f[3]), Number(f[4]), Number(f[5]), Number(f[6]));
    if (ok === f[8] && reason === f[9] && String(lvl) === f[10]) pass++;
    else { fail++; console.error(`EFFECTIVE FAIL want=${f[8]}/${f[9]}/${f[10]} got=${ok}/${reason}/${lvl}`); }
  } else if (f[0] === 'AUDIT') {
    const sig = hmacHex(f[1], f[2]), hash = sha256Hex(prev + sig);
    if (sig === f[4] && hash === f[5]) pass++; else { fail++; console.error('AUDIT FAIL'); }
    prev = hash;
  }
}
console.log(`node: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
