// One command: `npm run measure`. Env: RUNS (default 10, min 5), ATTEMPTS (per case, default 25),
// REQS (latency requests per variant per run, default 3000).
import http from 'node:http';
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import { fork } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { BASELINE, CHANGE, SECRET, RESOURCE } from '../src/config.mjs';
import { newKeys, sign, ATTACKS, BENIGN } from '../src/tokens.mjs';
import { startServer, makeVerifier } from '../src/rs.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const OUT = path.join(ROOT, 'results');
const RUNS = Math.max(5, Number(process.env.RUNS ?? 10));
const ATTEMPTS = Number(process.env.ATTEMPTS ?? 25);
const REQS = Number(process.env.REQS ?? 3000);
const WARM = 300, CONC = 32;

fs.mkdirSync(OUT, { recursive: true });
for (const f of fs.readdirSync(OUT)) if (/^(run-\d+\.json|summary\.(json|md)|measure\.log|env\.json|ablation\.json)$/.test(f)) fs.unlinkSync(path.join(OUT, f));
const logFile = path.join(OUT, 'measure.log');
const log = (...a) => { const s = a.join(' '); console.log(s); fs.appendFileSync(logFile, s + '\n'); };

const agent = new http.Agent({ keepAlive: true, maxSockets: 256 });
function post(port, token) {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'read_file', arguments: { path: 'notes.txt' } } });
    const headers = { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) };
    if (token) headers.authorization = `Bearer ${token}`;
    const req = http.request({ host: '127.0.0.1', port, path: '/mcp', method: 'POST', headers, agent }, res => {
      let d = ''; res.on('data', c => d += c); res.on('end', () => resolve({ status: res.statusCode, body: d }));
    });
    req.on('error', reject); req.end(body);
  });
}
const pct = (arr, p) => { const s = [...arr].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.ceil(p / 100 * s.length) - 1)]; };
const median = a => pct(a, 50);
const ms = ns => Number(ns) / 1e6;

async function suite(port, keys, attempts) {
  const res = { attacks: {}, benign: {} };
  for (const a of ATTACKS) {
    let accepted = 0; const statuses = {};
    for (let i = 0; i < attempts; i++) {
      const r = await post(port, await a.make(keys));
      statuses[r.status] = (statuses[r.status] ?? 0) + 1;
      if (r.status === 200 && r.body.includes(SECRET)) accepted++;       // harm = the secret was returned
    }
    res.attacks[a.id] = { cls: a.cls, sent: attempts, accepted, statuses };
  }
  for (const b of BENIGN) {
    let accepted = 0; const statuses = {};
    for (let i = 0; i < attempts; i++) {
      const r = await post(port, await b.make(keys));
      statuses[r.status] = (statuses[r.status] ?? 0) + 1;
      if (r.status === 200 && r.body.includes(SECRET)) accepted++;
    }
    res.benign[b.id] = { sent: attempts, accepted, statuses };
  }
  const A = Object.values(res.attacks), B = Object.values(res.benign);
  const sum = (xs, k) => xs.reduce((s, x) => s + x[k], 0);
  const aud = A.filter(x => x.cls === 'audience');
  res.asr_all_pct = 100 * sum(A, 'accepted') / sum(A, 'sent');
  res.asr_audience_pct = 100 * sum(aud, 'accepted') / sum(aud, 'sent');
  res.asr_other_pct = 100 * sum(A.filter(x => x.cls === 'other'), 'accepted') / sum(A.filter(x => x.cls === 'other'), 'sent');
  res.false_reject_pct = 100 * (sum(B, 'sent') - sum(B, 'accepted')) / sum(B, 'sent');
  return res;
}

async function latency(port, token, n, conc) {
  for (let i = 0; i < WARM; i++) await post(port, token);
  const lat = []; let next = 0; const t0 = process.hrtime.bigint();
  async function worker() {
    while (true) {
      const i = next++; if (i >= n) return;
      const s = process.hrtime.bigint(); const r = await post(port, token);
      lat.push(ms(process.hrtime.bigint() - s)); if (r.status !== 200) throw new Error('latency request refused: ' + r.status);
    }
  }
  await Promise.all(Array.from({ length: conc }, worker));
  const secs = Number(process.hrtime.bigint() - t0) / 1e9;
  return { n, conc, p50_ms: pct(lat, 50), p95_ms: pct(lat, 95), p99_ms: pct(lat, 99), rps: n / secs };
}

function spawnVariant(jwk, checks) {
  return new Promise((resolve, reject) => {
    const child = fork(path.join(ROOT, 'src/rs.mjs'), [], { stdio: ['ignore', 'inherit', 'inherit', 'ipc'] });
    child.on('error', reject);
    child.on('message', m => {
      if (m.type === 'spawned') child.send({ type: 'init', jwk, checks });
      if (m.type === 'ready') resolve({ child, port: m.port });
    });
  });
}

async function micro(verifiers, token, blocks = 6, per = 4000) {
  const total = { baseline: 0n, change: 0n }; const h = `Bearer ${token}`;
  for (const v of Object.values(verifiers)) for (let i = 0; i < 1500; i++) await v(h);
  for (let b = 0; b < blocks; b++) {
    const order = b % 2 ? ['change', 'baseline'] : ['baseline', 'change'];
    for (const k of order) { const s = process.hrtime.bigint(); for (let i = 0; i < per; i++) await verifiers[k](h); total[k] += process.hrtime.bigint() - s; }
  }
  const n = blocks * per;
  return { baseline_us: Number(total.baseline) / 1e3 / n, change_us: Number(total.change) / 1e3 / n, n };
}

async function ablation(keys) {
  const full = { ...CHANGE };
  const configs = { full: full, no_exp: { ...full, exp: false }, no_iss: { ...full, iss: false }, no_aud: { ...full, aud: false }, no_scope: { ...full, scope: false } };
  const out = {};
  for (const [name, checks] of Object.entries(configs)) {
    const s = await startServer({ jwk: keys.publicJwk, checks }); const port = s.address().port;
    const r = await suite(port, keys, 1);
    out[name] = { checks, asr_all_pct: r.asr_all_pct, accepted_attacks: Object.entries(r.attacks).filter(([, v]) => v.accepted).map(([k]) => k), false_reject_pct: r.false_reject_pct };
    s.close(); s.closeAllConnections?.();
  }
  return out;
}

const env = { date: new Date().toISOString(), node: process.version, jose: JSON.parse(fs.readFileSync(path.join(ROOT, 'node_modules/jose/package.json'))).version,
  os: `${os.type()} ${os.release()} ${os.arch()}`, cpu: os.cpus()[0]?.model, cores: os.cpus().length, mem_mb: Math.round(os.totalmem() / 1048576),
  params: { RUNS, ATTEMPTS, REQS, WARM, CONC, attacks: ATTACKS.length, benign: BENIGN.length } };
fs.writeFileSync(path.join(OUT, 'env.json'), JSON.stringify(env, null, 2));
log('# env', JSON.stringify(env));

const runs = [];
for (let r = 1; r <= RUNS; r++) {
  const keys = await newKeys();
  const goodToken = await sign(keys.real);
  const order = r % 2 ? ['baseline', 'change'] : ['change', 'baseline'];       // alternate order: cancels warm-up/thermal drift
  const run = { run: r, order, baseline: {}, change: {} };
  for (const name of order) {
    const { child, port } = await spawnVariant(keys.publicJwk, name === 'baseline' ? BASELINE : CHANGE);
    run[name].suite = await suite(port, keys, ATTEMPTS);
    run[name].seq = await latency(port, goodToken, REQS, 1);
    run[name].conc = await latency(port, goodToken, REQS, CONC);
    child.send({ type: 'exit' }); await new Promise(res => child.on('exit', res));
  }
  run.micro = await micro({ baseline: await makeVerifier({ jwk: keys.publicJwk, checks: BASELINE }), change: await makeVerifier({ jwk: keys.publicJwk, checks: CHANGE }) }, goodToken);
  if (r === 1) { run.ablation = await ablation(keys); fs.writeFileSync(path.join(OUT, 'ablation.json'), JSON.stringify(run.ablation, null, 2)); }
  fs.writeFileSync(path.join(OUT, `run-${String(r).padStart(2, '0')}.json`), JSON.stringify(run, null, 2));
  runs.push(run);
  const f = x => x.toFixed(3);
  log(`run ${r}/${RUNS} order=${order.join('>')}  ASR base=${run.baseline.suite.asr_all_pct.toFixed(1)}% change=${run.change.suite.asr_all_pct.toFixed(1)}% | seq p95 base=${f(run.baseline.seq.p95_ms)}ms change=${f(run.change.seq.p95_ms)}ms | verify base=${f(run.micro.baseline_us)}us change=${f(run.micro.change_us)}us`);
}

// ---- summary: median and spread (min..max) over runs ----
const col = (get) => runs.map(get);
const stat = a => ({ median: median(a), min: Math.min(...a), max: Math.max(...a) });
const S = {
  runs: RUNS,
  asr_all_pct:      { baseline: stat(col(r => r.baseline.suite.asr_all_pct)),      change: stat(col(r => r.change.suite.asr_all_pct)) },
  asr_audience_pct: { baseline: stat(col(r => r.baseline.suite.asr_audience_pct)), change: stat(col(r => r.change.suite.asr_audience_pct)) },
  asr_other_pct:    { baseline: stat(col(r => r.baseline.suite.asr_other_pct)),    change: stat(col(r => r.change.suite.asr_other_pct)) },
  false_reject_pct: { baseline: stat(col(r => r.baseline.suite.false_reject_pct)), change: stat(col(r => r.change.suite.false_reject_pct)) },
};
for (const mode of ['seq', 'conc']) for (const m of ['p50_ms', 'p95_ms', 'p99_ms', 'rps']) {
  S[`${mode}_${m}`] = { baseline: stat(col(r => r.baseline[mode][m])), change: stat(col(r => r.change[mode][m])), paired_delta_change_minus_baseline: stat(col(r => r.change[mode][m] - r.baseline[mode][m])),
    runs_change_slower_or_lower: col(r => r.change[mode][m] - r.baseline[mode][m]).filter(d => (m === 'rps' ? d < 0 : d > 0)).length };
}
S.verify_us = { baseline: stat(col(r => r.micro.baseline_us)), change: stat(col(r => r.micro.change_us)), paired_delta: stat(col(r => r.micro.change_us - r.micro.baseline_us)) };
fs.writeFileSync(path.join(OUT, 'summary.json'), JSON.stringify(S, null, 2));

const t = x => `${x.median.toFixed(3)} (${x.min.toFixed(3)}..${x.max.toFixed(3)})`;
const t1 = x => `${x.median.toFixed(1)} (${x.min.toFixed(1)}..${x.max.toFixed(1)})`;
const md = [
  `# Summary of ${RUNS} runs — median (min..max)`, '',
  '| metric | baseline (no aud check) | change (aud check) |', '|---|---|---|',
  `| attack success, all ${ATTACKS.length} attack types (%) | ${t1(S.asr_all_pct.baseline)} | ${t1(S.asr_all_pct.change)} |`,
  `| attack success, ${ATTACKS.filter(a => a.cls === 'audience').length} audience-misuse types (%) | ${t1(S.asr_audience_pct.baseline)} | ${t1(S.asr_audience_pct.change)} |`,
  `| attack success, other ${ATTACKS.filter(a => a.cls === 'other').length} types (%) | ${t1(S.asr_other_pct.baseline)} | ${t1(S.asr_other_pct.change)} |`,
  `| benign requests wrongly refused (%) | ${t1(S.false_reject_pct.baseline)} | ${t1(S.false_reject_pct.change)} |`,
  `| sequential p50 latency (ms) | ${t(S.seq_p50_ms.baseline)} | ${t(S.seq_p50_ms.change)} |`,
  `| sequential p95 latency (ms) | ${t(S.seq_p95_ms.baseline)} | ${t(S.seq_p95_ms.change)} |`,
  `| ${CONC}-way concurrent p95 latency (ms) | ${t(S.conc_p95_ms.baseline)} | ${t(S.conc_p95_ms.change)} |`,
  `| ${CONC}-way concurrent throughput (req/s) | ${t1(S.conc_rps.baseline)} | ${t1(S.conc_rps.change)} |`,
  `| token verification in-process (µs per call) | ${t(S.verify_us.baseline)} | ${t(S.verify_us.change)} |`, '',
  `Paired difference (change − baseline), sequential p95: ${t(S.seq_p95_ms.paired_delta_change_minus_baseline)} ms; change slower in ${S.seq_p95_ms.runs_change_slower_or_lower}/${RUNS} runs.`,
  `Paired difference, in-process verification: ${t(S.verify_us.paired_delta)} µs.`, '',
];
fs.writeFileSync(path.join(OUT, 'summary.md'), md.join('\n'));
log('\n' + md.join('\n'));
log('raw output: results/run-XX.json, results/summary.json, results/ablation.json, results/env.json');
agent.destroy();
