// waf-tester: local server. Node 24 built-ins only. Binds to 127.0.0.1.
import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync, writeFileSync, mkdirSync, existsSync, chmodSync, rmSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generate, normalizeExport, sha256, buildCrsIndex, diffPolicies, PROFILES } from './lib/policy.js';
import { evaluateCustomRules } from './lib/custom-rules.js';
import { inspect, validateConfig, restart, stop, health, engineDir, removeLegacyEngine } from './lib/engine.js';
import { findEnvelope, decryptEnvelope, alertKeyAvailable } from './lib/alert.js';
import { textFields, bodyWith, scan as fieldScan, summarize as fieldSummary, PATTERNS } from './lib/fieldscan.js';
import { extractEndpoints } from './lib/endpoints.js';
import { testLiveStg, STG_HOSTS } from './lib/live-stg.js';
import { requestReport, requestMarkdown } from './lib/request-report.js';
import { buildLivePlan, liveHistoryMarkdown } from './lib/live-batch.js';
import { randomUUID } from 'node:crypto';

const ROOT = dirname(fileURLToPath(import.meta.url));
const DATA = join(ROOT, 'data');
const PORT = Number(process.env.PORT ?? 7932);
// Engines listen on 127.0.0.1 from this port up, one per policy that has been tested against.
const ENGINE_PORT_BASE = Number(process.env.ENGINE_PORT_BASE ?? 8933);
// Saved requests aren't tied to an environment; the value only keeps old request hashes stable.
const REQ_ENV = 'prod';

for (const d of ['', 'policies', 'engine', 'logs']) mkdirSync(join(DATA, d), { recursive: true });
chmodSync(DATA, 0o700);
const db = new DatabaseSync(join(DATA, 'waf-tester.db'));
chmodSync(join(DATA, 'waf-tester.db'), 0o600);
db.exec(`
  CREATE TABLE IF NOT EXISTS policies (id INTEGER PRIMARY KEY, env TEXT, imported_at TEXT, read_from_azure TEXT, policy_name TEXT,
    etag TEXT, sha256 TEXT UNIQUE, file TEXT, report_json TEXT, runtime_json TEXT, active INTEGER DEFAULT 0);
  CREATE TABLE IF NOT EXISTS requests (id INTEGER PRIMARY KEY, created_at TEXT, env TEXT, method TEXT, path TEXT, endpoint TEXT,
    headers_json TEXT, body TEXT, req_hash TEXT UNIQUE, label TEXT);
  CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY, request_id INTEGER REFERENCES requests(id) ON DELETE CASCADE,
    policy_id INTEGER, created_at TEXT, verdict TEXT, score INTEGER, threshold INTEGER, families TEXT, confidence TEXT, result_json TEXT);
  CREATE INDEX IF NOT EXISTS runs_req ON runs(request_id, policy_id);
  CREATE TABLE IF NOT EXISTS live_history (id INTEGER PRIMARY KEY, batch_id TEXT, created_at TEXT, method TEXT, url TEXT,
    body TEXT, label TEXT, fields_json TEXT, result_json TEXT);
  -- Temporary local exclusions (not in Azure): rule/field pairs already found, hidden so a replay surfaces new ones. variable '' = whole rule.
  CREATE TABLE IF NOT EXISTS assumed_exclusions (id INTEGER PRIMARY KEY, policy_id INTEGER, rule TEXT, variable TEXT, selector TEXT,
    rule_group TEXT, rule_message TEXT, requests INTEGER, endpoints_json TEXT, created_at TEXT, UNIQUE(policy_id, rule, variable, selector));
  PRAGMA foreign_keys = ON;
`);
// Multi-policy columns (added 2026-12-09): a display name, "test against" selection, rule-set profile and engine port.
const cols = new Set(db.prepare('PRAGMA table_info(policies)').all().map(c => c.name));
for (const [c, type] of [['name', 'TEXT'], ['selected', 'INTEGER DEFAULT 0'], ['profile', 'TEXT'], ['port', 'INTEGER']])
    if (!cols.has(c)) db.exec(`ALTER TABLE policies ADD COLUMN ${c} ${type}`);
if (!cols.has('selected')) db.exec('UPDATE policies SET selected = active');

const now = () => new Date().toISOString();
const getPolicy = id => db.prepare('SELECT * FROM policies WHERE id = ?').get(Number(id));
const selectedPolicies = () => db.prepare('SELECT * FROM policies WHERE selected = 1 ORDER BY id').all();
const isoDay = s => { const d = new Date(String(s ?? '').replace(/,/g, '').replace(/ UTC$/, 'Z')); return Number.isNaN(d.getTime()) ? null : d.toISOString().slice(0, 10); };
const dayOf = p => isoDay(p.read_from_azure) ?? p.imported_at.slice(0, 10);
const nameOf = p => p.name || `${p.env} ${dayOf(p)}`;
const label = p => `${nameOf(p)} · ${p.env} · ${dayOf(p)} · ${p.etag.slice(0, 8)}`;
const brief = p => ({ id: p.id, name: nameOf(p), label: label(p), env: p.env, profile: p.profile, exact: p.profile ? PROFILES[p.profile].exact : true });
const assumedFor = policyId => db.prepare('SELECT * FROM assumed_exclusions WHERE policy_id = ? ORDER BY rule, selector').all(policyId);
const engineOf = p => ({ id: p.id, port: p.port, crsVersion: PROFILES[p.profile ?? 'crs32'].crsVersion });

function freePort() {
    const used = new Set(db.prepare('SELECT port FROM policies WHERE port IS NOT NULL').all().map(r => r.port));
    let port = ENGINE_PORT_BASE;
    while (used.has(port)) port++;
    return port;
}

// ---------- policies ----------
/** Generates the policy's engine config and makes sure its engine runs it. Restarts only when the config changed. */
async function prepare(policy, { force = false } = {}) {
    const json = JSON.parse(readFileSync(policy.file, 'utf8'));
    const out = generate(json, String(policy.id), assumedFor(policy.id));
    if (!policy.port) {
        db.prepare('UPDATE policies SET port = ? WHERE id = ?').run(freePort(), policy.id);
        policy = getPolicy(policy.id);
    }
    db.prepare('UPDATE policies SET profile = ? WHERE id = ?').run(out.runtime.profile, policy.id);
    policy = getPolicy(policy.id);
    const engine = engineOf(policy);
    const dir = engineDir(policy.id);
    mkdirSync(dir, { recursive: true });
    const previous = Object.fromEntries(Object.keys(out.files).map(f => [f, existsSync(join(dir, f)) ? readFileSync(join(dir, f), 'utf8') : null]));
    const changed = Object.entries(out.files).some(([f, text]) => previous[f] !== text);
    if (changed || force || !(await health(engine.port))) {
        for (const [f, text] of Object.entries(out.files)) writeFileSync(join(dir, f), text);
        const check = await validateConfig(engine);
        const rollback = () => { for (const [f, text] of Object.entries(previous)) if (text !== null) writeFileSync(join(dir, f), text); };
        if (!check.ok) {
            rollback();
            throw new Error(`Engine rejected the generated config for ${nameOf(policy)}; previous config kept.\n${check.error}`);
        }
        await restart(engine);
        const probe = await inspect(engine, { method: 'GET', path: '/', host: out.runtime.site, headers: { 'user-agent': 'waf-tester', accept: '*/*' }, body: '' });
        if (probe.policyMarker !== String(policy.id)) throw new Error(`Engine reports policy ${probe.policyMarker}, expected ${policy.id}`);
    }
    db.prepare('UPDATE policies SET report_json = ?, runtime_json = ? WHERE id = ?').run(JSON.stringify(out.report), JSON.stringify(out.runtime), policy.id);
    return { policy: getPolicy(policy.id), report: out.report };
}

async function setSelected(id, on) {
    const p = getPolicy(id);
    if (!p) throw new Error('No such policy');
    if (on) await prepare(p);
    else await stop(engineOf(p));
    db.prepare('UPDATE policies SET selected = ? WHERE id = ?').run(on ? 1 : 0, p.id);
    return brief(getPolicy(p.id));
}

async function importPolicy(text, name) {
    const json = JSON.parse(text);
    const meta = normalizeExport(json);
    const hash = sha256(text);
    let row = db.prepare('SELECT * FROM policies WHERE sha256 = ?').get(hash);
    const existed = !!row;
    if (!row) {
        mkdirSync(join(DATA, 'policies', meta.env), { recursive: true });
        const stamp = now().replace(/[-:]/g, '').slice(0, 13).replace('T', '-');
        const file = join(DATA, 'policies', meta.env, `${stamp}_${meta.etag.slice(0, 8)}_${hash.slice(0, 8)}.json`);
        writeFileSync(file, text, { mode: 0o600 });
        const r = db.prepare('INSERT INTO policies (env, imported_at, read_from_azure, policy_name, etag, sha256, file, name) VALUES (?,?,?,?,?,?,?,?)')
            .run(meta.env, now(), meta.readFromAzure, meta.policyName, meta.etag, hash, file, name || null);
        row = getPolicy(r.lastInsertRowid);
    }
    const { report } = await prepare(row);
    db.prepare('UPDATE policies SET selected = 1 WHERE id = ?').run(row.id);
    // A newer export of the same policy replaces the older one in "test against"; the older one stays for comparisons.
    const older = db.prepare('SELECT * FROM policies WHERE selected = 1 AND env = ? AND policy_name = ? AND id < ?').all(meta.env, meta.policyName, row.id);
    for (const o of older) await setSelected(o.id, false);
    return { ...brief(getPolicy(row.id)), report, existed, replaced: older.map(brief) };
}

async function deletePolicy(id) {
    const p = getPolicy(id);
    if (!p) throw new Error('No such policy');
    await stop(engineOf(p));
    db.prepare('DELETE FROM runs WHERE policy_id = ?').run(p.id);
    db.prepare('DELETE FROM policies WHERE id = ?').run(p.id);
    rmSync(engineDir(p.id), { recursive: true, force: true });
    rmSync(p.file, { force: true });
    db.exec('VACUUM');
    return { deleted: p.id };
}

// ---------- testing ----------
const MASK = new Set(['authorization', 'cookie', 'x-api-key']);
function normalizeRequest(input) {
    let headers = input.headers ?? {};
    if (typeof headers === 'string') {
        headers = Object.fromEntries(headers.split('\n').map(l => l.match(/^\s*([^:\s]+)\s*:\s*(.*)$/)).filter(Boolean).map(m => [m[1], m[2].trim()]));
    }
    headers = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)]));
    delete headers.host;
    delete headers['content-length'];
    for (const k of Object.keys(headers)) {
        if (!MASK.has(k)) continue;
        headers[k] = k === 'cookie'
            ? headers[k].split(/;\s*/).map(c => { const [n, ...v] = c.split('='); return `${n}=${'x'.repeat(v.join('=').length)}`; }).join('; ')
            : headers[k].replace(/\S+$/, m => 'x'.repeat(m.length));
    }
    const body = input.body ?? '';
    const notes = [];
    if (body && !headers['content-type']) {
        try { JSON.parse(body); headers['content-type'] = 'application/json'; notes.push('Added Content-Type: application/json.'); } catch { /* not JSON */ }
    }
    let path = (input.path ?? '/').trim();
    if (/^https?:\/\//i.test(path)) { const u = new URL(path); path = u.pathname + u.search; }
    if (!path.startsWith('/')) path = '/' + path;
    if (/\s/.test(path)) throw new Error('Path contains spaces; URL-encode it.');
    return { method: (input.method ?? 'POST').toUpperCase(), path, headers, body, label: input.label ?? '', notes };
}

const endpointOf = path =>
    path.split('?')[0].split('/').map(s => (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s) || /^[0-9a-f]{24}$/i.test(s) || /^\d+$/.test(s) ? ':id' : s)).join('/');

async function runTest(req, policy) {
    const runtime = JSON.parse(policy.runtime_json);
    const profile = runtime.profile ?? 'crs32';
    const CRS = buildCrsIndex(profile);
    const full = { ...req, host: runtime.site, headers: { ...req.headers, host: runtime.site } };
    const custom = evaluateCustomRules(runtime.customRules, full);
    const engine = await inspect(engineOf(policy), { ...req, host: runtime.site });
    const notes = [...req.notes];
    if (engine.policyMarker !== String(policy.id)) notes.push(`Engine ran policy ${engine.policyMarker}, not ${policy.id}. Untick and tick the policy again.`);

    let forcedBlock = null;
    const managed = engine.matches.map(m => {
        const crs = CRS[m.id];
        const override = runtime.ruleOverrides?.[m.id];
        const score = override === 'Log' ? 0 : m.score;
        if (override === 'Block' || m.general) forcedBlock ??= m.id;
        const selector = m.variable.startsWith('ARGS:') ? azureSelector(m.variable.slice(5)) : null;
        return {
            ...m, score, override, selector,
            group: crs?.group ?? (m.general || m.localOnly ? 'General' : ''),
            pl: crs?.pl,
            link: crs ? `https://github.com/coreruleset/coreruleset/blob/v${PROFILES[profile].crsVersion}/rules/${crs.file}#L${crs.line}` : null
        };
    });
    const score = managed.reduce((s, m) => s + m.score, 0);
    if (engine.engineTotal && engine.engineTotal !== score) notes.push(`Engine total score ${engine.engineTotal} differs from computed ${score}.`);
    const managedBlock = score >= runtime.threshold || !!forcedBlock;

    let verdict;
    if (custom.decision?.action === 'Allow') verdict = 'allowed';
    else if (custom.decision?.action === 'Block') verdict = 'block';
    else verdict = managedBlock ? 'block' : 'pass';

    let confidence = 'high';
    if (custom.results.some(r => r.status === 'ambiguous') || managed.some(m => /^9(11|20)/.test(m.id)) || !PROFILES[profile].exact) confidence = 'medium';
    if (Buffer.byteLength(req.body) > runtime.inspectLimitBytes || custom.uncertain || notes.some(n => n.startsWith('Engine ran'))) confidence = 'low';
    if (Buffer.byteLength(req.body) > runtime.inspectLimitBytes) notes.push(`Body is larger than the ${runtime.inspectLimitBytes / 1024} KB Azure inspects.`);
    if (managed.some(m => /^9(11|20)/.test(m.id))) notes.push('Protocol/method rules (911/920) depend on headers; real browser headers may differ.');

    const families = new Set(managed.map(m => (m.general || m.localOnly ? 'general' : m.id.slice(0, 3))));
    if (custom.results.some(r => r.status === 'matched' && r.action === 'Block')) families.add('custom');
    return {
        verdict, score, threshold: runtime.threshold, confidence, managed,
        managedWouldBlock: managedBlock,
        custom: custom.results, customDecision: custom.decision,
        notEvaluated: [...runtime.notEvaluated, 'Custom rules on client IP / geo and rate limits'],
        notes, families: [...families].sort(),
        policy: { ...brief(policy), site: runtime.site, policyName: policy.policy_name, crsVersion: PROFILES[profile].crsVersion }
    };
}

/** Tests one request against several policies at once (each engine is separate, so they run in parallel). */
const runAll = (req, policies) => Promise.all(policies.map(p => runTest(req, p)));

// Field scan: synthetic risky inputs in every user-typed field of an endpoint's saved requests (paths only).
const FIELD_SCAN_FILE = join(DATA, 'fieldscan.json');
let fieldScanJob = { status: 'idle' };
function fieldScanState() {
    const report = existsSync(FIELD_SCAN_FILE) ? JSON.parse(readFileSync(FIELD_SCAN_FILE, 'utf8')) : null;
    return { ...fieldScanJob, report, patterns: PATTERNS };
}
const BACKEND_ROOT = process.env.RIQS_BACKEND ?? join(ROOT, '..', 'l3-netcore-riqs-business');
const SCAN_PATH = '/api/business-praxismonitor/PraxisMonitorWebService/PraxisMonitorCommand/UpdatePraxisTaskStatus';

let liveBatch = { status: 'idle' }, livePlan = null, liveIndex = 0, liveStop = false;
const liveEndpoints = () => extractEndpoints(BACKEND_ROOT, { includeScalars: true });
const LIVE_CHECKPOINT = join(DATA, 'live-batch-checkpoint.json');
function saveLiveCheckpoint() {
    if (liveBatch.id) writeFileSync(LIVE_CHECKPOINT, JSON.stringify(liveBatch), { mode: 0o600 });
}
if (existsSync(LIVE_CHECKPOINT)) {
    try {
        const saved = JSON.parse(readFileSync(LIVE_CHECKPOINT, 'utf8'));
        if (saved.id && !['idle', 'done'].includes(saved.status)) {
            const plan = buildLivePlan(liveEndpoints(), saved.mode);
            if (plan.tasks.length === saved.total && (!saved.planHash || saved.planHash === sha256(JSON.stringify(plan.tasks)))) {
                livePlan = plan; liveIndex = saved.done;
                liveBatch = { ...saved, status: saved.status === 'needs-token' ? 'needs-token' : 'paused', message: 'Progress restored. Set a fresh global token and Resume; credentials were not saved.' };
            }
        }
    } catch { liveBatch = { status: 'idle', message: 'Saved batch could not be restored. History is still available.' }; }
}
function liveRows(q, limit = 100) {
    const clauses = [], args = [];
    if (q.get('id')) { clauses.push('id = ?'); args.push(Number(q.get('id'))); }
    if (q.get('batch')) { clauses.push('batch_id = ?'); args.push(q.get('batch')); }
    if (q.get('search')) { clauses.push('(url LIKE ? OR label LIKE ? OR fields_json LIKE ?)'); const s = `%${q.get('search')}%`; args.push(s, s, s); }
    const where = clauses.length ? ' WHERE ' + clauses.join(' AND ') : '';
    const total = db.prepare('SELECT COUNT(*) n FROM live_history' + where).get(...args).n;
    const offset = Math.max(0, Number(q.get('offset')) || 0);
    const rows = db.prepare('SELECT * FROM live_history' + where + ' ORDER BY id DESC LIMIT ? OFFSET ?').all(...args, limit, offset)
        .map(({ fields_json, result_json, ...row }) => ({ ...row, fields: JSON.parse(fields_json), result: JSON.parse(result_json) }));
    return { total, rows, offset, limit };
}
async function liveAndSave(input, meta = {}) {
    const result = await testLiveStg(input);
    const row = db.prepare('INSERT INTO live_history(batch_id,created_at,method,url,body,label,fields_json,result_json) VALUES(?,?,?,?,?,?,?,?)')
        .run(meta.batchId ?? null, result.startedAt, result.method, result.url, String(input.body ?? ''), meta.label ?? 'Manual live STG request', JSON.stringify(meta.fields ?? []), JSON.stringify(result));
    return { ...result, historyId: Number(row.lastInsertRowid) };
}
async function workLiveBatch(token) {
    liveStop = false;
    liveBatch.status = 'running';
    delete liveBatch.message;
    delete liveBatch.finishedAt;
    try {
        while (liveIndex < livePlan.tasks.length && !liveStop) {
            const task = livePlan.tasks[liveIndex];
            liveBatch.current = task.path + ' · ' + task.label;
            try {
                const result = await liveAndSave({ host: liveBatch.host, token, method: 'POST', path: task.path, body: task.body }, { batchId: liveBatch.id, label: task.label, fields: task.fields });
                if ((result.status === 401 && token) || result.status === 429) {
                    liveBatch.status = result.status === 401 ? 'needs-token' : 'paused';
                    liveBatch.message = result.status === 401 ? 'Token missing, expired or not accepted. Enter a fresh token and Resume.' : 'Rate limited (429). Wait before resuming.';
                    return;
                }
                liveBatch.blocked += result.verdict === 'waf-block' ? 1 : 0;
                liveBatch.loginRequired += result.verdict === 'login-required' ? 1 : 0;
                liveBatch.other += !['waf-block', 'login-required'].includes(result.verdict) ? 1 : 0;
                liveIndex++; liveBatch.done = liveIndex;
                saveLiveCheckpoint();
            } catch (error) {
                liveBatch.status = 'paused'; liveBatch.message = `Request failed: ${error.message}. Resume to retry this request.`; return;
            }
            await new Promise(resolve => setTimeout(resolve, 300));
        }
        liveBatch.status = liveStop ? 'paused' : 'done';
        liveBatch.finishedAt = now();
    } finally { token = ''; saveLiveCheckpoint(); }
}
function startLiveBatch(input) {
    if (liveBatch.status === 'running') throw new Error('A live batch is already running.');
    if (!STG_HOSTS.includes(input.host)) throw new Error('Choose a listed staging host.');
    if (input.reviewed !== true) throw new Error('Review the endpoint plan before starting live requests.');
    livePlan = buildLivePlan(liveEndpoints(), input.mode ?? 'endpoint');
    liveIndex = 0;
    liveBatch = { id: randomUUID(), status: 'starting', host: input.host, mode: livePlan.mode, total: livePlan.tasks.length, done: 0,
        endpoints: livePlan.included.length, skipped: livePlan.skipped, blocked: 0, loginRequired: 0, other: 0, startedAt: now(), planHash: sha256(JSON.stringify(livePlan.tasks)) };
    const token = String(input.token ?? ''); input.token = '';
    workLiveBatch(token).catch(error => { liveBatch.status = 'error'; liveBatch.message = error.message; });
    return liveBatch;
}

/**
 * Fields of every POST endpoint: from the backend source (request classes) and from saved requests (which also cover
 * types the source can't expand, like InsuranceCase). Merged by field name, since Azure exclusions match names on any path.
 */
function scanTargets() {
    const endpoints = existsSync(BACKEND_ROOT) ? extractEndpoints(BACKEND_ROOT) : [];
    const saved = new Map();
    for (const r of db.prepare('SELECT endpoint, body FROM requests WHERE method = ?').all('POST')) (saved.get(r.endpoint) ?? saved.set(r.endpoint, []).get(r.endpoint)).push(r.body);
    // Only real app endpoints: saved test requests to made-up paths (e.g. the acceptance tests' /api/x) are left out.
    const paths = new Set([...endpoints.map(e => e.path), ...[...saved.keys()].filter(p => p.startsWith('/api/business-praxismonitor/'))]);
    const fields = new Map(); // path -> { path, selector, endpoints:Set }
    const perEndpoint = [];
    for (const path of paths) {
        const ep = endpoints.find(e => e.path === path);
        const samples = [...(ep?.body ? [ep.body] : []), ...(saved.get(path) ?? [])];
        const fs = textFields(samples);
        for (const f of fs) (fields.get(f.path) ?? fields.set(f.path, { ...f, endpoints: new Set() }).get(f.path)).endpoints.add(path);
        perEndpoint.push({ path, type: ep?.type ?? null, fields: fs.length, fromSource: !!ep, saved: saved.get(path)?.length ?? 0, unknownTypes: ep?.unknownTypes ?? [], sample: ep?.body ?? null });
    }
    return { fields: [...fields.values()], endpoints: perEndpoint.sort((a, b) => a.path.localeCompare(b.path)), backendFound: endpoints.length > 0 };
}

function startFieldScan() {
    if (fieldScanJob.status === 'running') throw new Error('A field scan is already running.');
    const policies = needPolicies();
    const { fields, endpoints, backendFound } = scanTargets();
    if (!fields.length) throw new Error(`No fields to scan: the backend source (${BACKEND_ROOT}) wasn't found and no requests are saved.`);
    fieldScanJob = { status: 'running', fields: fields.length, endpoints: endpoints.length, done: 0, total: PATTERNS.length, startedAt: now() };
    (async () => {
        // A harmless body per endpoint first: shows paths a custom rule blocks whatever the content.
        const pathBlocks = [];
        for (const e of endpoints) {
            const results = await runAll({ method: 'POST', path: e.path, headers: { 'content-type': 'application/json' }, body: JSON.stringify(e.sample ?? {}), label: '', notes: [] }, policies);
            for (const r of results.filter(r => r.verdict === 'block')) {
                pathBlocks.push({ path: e.path, policy: r.policy.name, rules: [...r.managed.filter(m => m.score > 0).map(m => m.id), ...(r.customDecision?.action === 'Block' ? [r.customDecision.rule] : [])] });
            }
        }
        const cells = await fieldScan({ fields, path: SCAN_PATH, run: req => runAll(req, policies), onProgress: d => { fieldScanJob.done = d; } });
        const endpointsOf = new Map();
        for (const f of fields) {
            const set = endpointsOf.get(f.selector) ?? endpointsOf.set(f.selector, new Set()).get(f.selector);
            f.endpoints.forEach(e => set.add(e));
        }
        const rows = fieldSummary(cells).map(r => ({ ...r, endpoints: [...(endpointsOf.get(r.field) ?? [])].sort() }));
        const report = {
            finishedAt: now(), backendFound,
            fields: [...endpointsOf.entries()].map(([selector, eps]) => ({ selector, endpoints: [...eps].sort() })).sort((a, b) => a.selector.localeCompare(b.selector)),
            endpoints: endpoints.map(({ sample, ...e }) => e),
            policies: policies.map(p => ({ id: p.id, name: nameOf(p), env: p.env })), patterns: PATTERNS.map(p => p.id),
            rows, pathBlocks,
            blockedFields: Object.fromEntries(policies.map(p => [nameOf(p), new Set(cells.filter(c => c.policy.id === p.id).map(c => c.field)).size]))
        };
        writeFileSync(FIELD_SCAN_FILE, JSON.stringify(report));
        fieldScanJob = { status: 'done', finishedAt: report.finishedAt };
    })().catch(e => { fieldScanJob = { status: 'error', error: e.message }; console.error('field scan:', e); });
    return fieldScanJob;
}

function summarize(results) {
    const blockedBy = results.filter(r => r.verdict === 'block').map(r => r.policy);
    const verdict = blockedBy.length ? 'block' : results.length && results.every(r => r.verdict === 'allowed') ? 'allowed' : 'pass';
    return { verdict, blockedBy, total: results.length };
}

function needPolicies() {
    const policies = selectedPolicies();
    if (!policies.length) throw new Error('No policy selected. Import a policy, or tick one under Policies.');
    return policies;
}

/** ModSecurity arg name (arrays repeat the parent key) -> Azure dotted selector. */
const azureSelector = name => name.split('.').filter((s, i, a) => !(i > 0 && s === a[i - 1]) && s !== 'array').join('.');

function saveRequest(req) {
    const hash = sha256(JSON.stringify([REQ_ENV, req.method, req.path, req.headers, req.body]));
    let row = db.prepare('SELECT id FROM requests WHERE req_hash = ?').get(hash);
    if (!row) {
        const r = db.prepare('INSERT INTO requests (created_at, env, method, path, endpoint, headers_json, body, req_hash, label) VALUES (?,?,?,?,?,?,?,?,?)')
            .run(now(), REQ_ENV, req.method, req.path, endpointOf(req.path), JSON.stringify(req.headers), req.body, hash, req.label);
        row = { id: r.lastInsertRowid };
    } else if (req.label) db.prepare('UPDATE requests SET label = ? WHERE id = ?').run(req.label, row.id);
    return Number(row.id);
}

function saveRuns(req, results) {
    const requestId = saveRequest(req);
    const ins = db.prepare('INSERT INTO runs (request_id, policy_id, created_at, verdict, score, threshold, families, confidence, result_json) VALUES (?,?,?,?,?,?,?,?,?)');
    for (const r of results) ins.run(requestId, r.policy.id, now(), r.verdict, r.score, r.threshold, `,${r.families.join(',')},`, r.confidence, JSON.stringify(r));
    return requestId;
}

// ---------- history ----------
/** Latest run per (request, policy). */
const LATEST_RUNS = `SELECT r.* FROM runs r WHERE r.id IN (SELECT MAX(id) FROM runs GROUP BY request_id, policy_id)`;

/**
 * Saved requests that pass the history filters, newest first, each with its latest run under every policy it was tested against
 * (selected policies first). `scope` holds the runs the filters looked at: the chosen policy's, else the selected policies', else all.
 */
function filtered(qs) {
    const policies = new Map(db.prepare('SELECT * FROM policies').all().map(p => [p.id, p]));
    const selected = new Set(selectedPolicies().map(p => p.id));
    const byReq = new Map();
    for (const r of db.prepare(LATEST_RUNS).all()) {
        if (!policies.has(r.policy_id)) continue;
        (byReq.get(r.request_id) ?? byReq.set(r.request_id, []).get(r.request_id)).push(r);
    }
    const fPolicy = qs.get('policy') ? Number(qs.get('policy')) : null;
    const out = [];
    for (const q of db.prepare('SELECT * FROM requests').all()) {
        const runs = (byReq.get(q.id) ?? []).sort((a, b) => (selected.has(b.policy_id) - selected.has(a.policy_id)) || a.policy_id - b.policy_id);
        if (!runs.length) continue;
        const scope = fPolicy ? runs.filter(r => r.policy_id === fPolicy) : runs.some(r => selected.has(r.policy_id)) ? runs.filter(r => selected.has(r.policy_id)) : runs;
        if (!scope.length) continue;
        if (qs.get('verdict') && !scope.some(r => r.verdict === qs.get('verdict'))) continue;
        if (qs.get('family') && !scope.some(r => r.families.includes(`,${qs.get('family')},`))) continue;
        if (qs.get('endpoint') && q.endpoint !== qs.get('endpoint')) continue;
        const last = runs.reduce((a, r) => (r.created_at > a ? r.created_at : a), '');
        if (qs.get('from') && last < qs.get('from')) continue;
        if (qs.get('to') && last > qs.get('to') + 'T23:59:59') continue;
        if (qs.get('q')) {
            const needle = qs.get('q').toLowerCase();
            if (![q.path, q.body, q.label].some(x => (x ?? '').toLowerCase().includes(needle))) continue;
        }
        out.push({ q, runs, scope, last });
    }
    out.sort((a, b) => (a.last < b.last ? 1 : a.last > b.last ? -1 : b.q.id - a.q.id));
    return { items: out, policies, selected };
}

/** One page of history. */
function history(qs) {
    const { items, policies, selected } = filtered(qs);
    const limit = Math.min(Math.max(Number(qs.get('limit') ?? 50), 1), 500);
    const offset = Math.max(Number(qs.get('offset') ?? 0), 0);
    const rows = items.slice(offset, offset + limit).map(({ q, runs, last }) => ({
        requestId: q.id, created_at: last, method: q.method, path: q.path, endpoint: q.endpoint, label: q.label,
        bodyPreview: (q.body ?? '').slice(0, 120),
        runs: runs.map(r => {
            const res = JSON.parse(r.result_json);
            return {
                policyId: r.policy_id, policyName: nameOf(policies.get(r.policy_id)), selected: selected.has(r.policy_id), verdict: r.verdict, score: r.score,
                rules: [...res.managed.map(m => m.id), ...res.custom.filter(c => c.status === 'matched' && c.action !== 'Log').map(c => c.name)]
            };
        })
    }));
    const endpoints = db.prepare('SELECT DISTINCT endpoint FROM requests ORDER BY endpoint').all().map(r => r.endpoint);
    return { rows, total: items.length, offset, limit, endpoints };
}

// Azure exclusion match variable for a ModSecurity target; null when the rule matched something an exclusion can't name (URI, body as a whole).
const EXCLUSION_VARIABLE = { ARGS: 'RequestArgNames', ARGS_NAMES: 'RequestArgKeys', REQUEST_HEADERS: 'RequestHeaderNames', REQUEST_HEADERS_NAMES: 'RequestHeaderKeys', REQUEST_COOKIES: 'RequestCookieNames', REQUEST_COOKIES_NAMES: 'RequestCookieKeys' };

/**
 * Blocked requests in the current filter, grouped by policy -> rule -> field: what DevSecOps needs to decide on exclusions.
 * Holds no payload values, matched text or labels, so it can be shared.
 */
function blockedGroups(qs) {
    const { items, policies } = filtered(qs);
    const groups = new Map();
    let blockedRequests = 0;
    for (const { q, scope } of items) {
        let counted = false;
        for (const run of scope.filter(r => r.verdict === 'block')) {
            if (!counted) { blockedRequests++; counted = true; }
            const res = JSON.parse(run.result_json);
            const p = policies.get(run.policy_id);
            const hits = [
                ...res.managed.filter(m => m.score > 0 || m.general).map(m => {
                    const [target, ...rest] = (m.variable || '').split(':');
                    const name = rest.join(':');
                    return {
                        rule: m.id, kind: 'managed', what: m.msg, group: m.group,
                        variable: name ? EXCLUSION_VARIABLE[target] ?? null : null,
                        field: target === 'ARGS' ? m.selector ?? name : target === 'MATCHED_VAR' ? '(field not known)' : name || target || '(request)'
                    };
                }),
                ...(res.customDecision?.action === 'Block' ? [{ rule: res.customDecision.rule, kind: 'custom', what: 'Custom rule', group: 'custom', variable: null, field: '(whole request)' }] : [])
            ];
            for (const h of hits) {
                const key = [run.policy_id, h.rule, h.field].join('|');
                const g = groups.get(key) ?? groups.set(key, {
                    policy: nameOf(p), azurePolicy: p.policy_name, env: p.env, site: JSON.parse(p.runtime_json ?? '{}').site ?? '',
                    rule: h.rule, kind: h.kind, ruleGroup: h.group, ruleMessage: h.what, matchVariable: h.variable, field: h.field,
                    requests: new Set(), endpoints: new Set(), firstTested: run.created_at, lastTested: run.created_at
                }).get(key);
                g.requests.add(q.id);
                g.endpoints.add(`${q.method} ${q.endpoint}`);
                if (run.created_at < g.firstTested) g.firstTested = run.created_at;
                if (run.created_at > g.lastTested) g.lastTested = run.created_at;
            }
        }
    }
    // Temporary local exclusions: they belong in the ask even once a re-run makes their requests pass.
    const scopeIds = qs.get('policy') ? [Number(qs.get('policy'))] : selectedPolicies().map(p => p.id);
    const assumedKeys = new Set();
    for (const pid of scopeIds) {
        const p = policies.get(pid);
        if (!p) continue;
        for (const a of assumedFor(pid)) {
            const field = a.variable ? a.selector : '(field not known)';
            const key = [pid, a.rule, field].join('|');
            assumedKeys.add(key);
            const g = groups.get(key) ?? groups.set(key, {
                policy: nameOf(p), azurePolicy: p.policy_name, env: p.env, site: JSON.parse(p.runtime_json ?? '{}').site ?? '',
                rule: a.rule, kind: 'managed', ruleGroup: a.rule_group, ruleMessage: a.rule_message, matchVariable: a.variable || null, field,
                requests: new Set(), endpoints: new Set(), firstTested: a.created_at, lastTested: a.created_at
            }).get(key);
            g.assumedRequests = a.requests;
            for (const e of JSON.parse(a.endpoints_json ?? '[]')) g.endpoints.add(e);
        }
    }
    const rows = [...groups.values()]
        .map(g => ({
            ...g, requests: Math.max(g.requests.size, g.assumedRequests ?? 0), endpoints: [...g.endpoints].sort(),
            status: g.assumedRequests != null ? 'excluded temporarily in the tester' : 'blocked',
            ask: g.kind === 'custom'
                ? `Custom rule ${g.rule} blocks these requests; review the rule.`
                : g.matchVariable
                    ? `Exclude rule ${g.rule} for ${g.matchVariable} Equals "${g.field}"`
                    : g.field === '(field not known)'
                        ? `Rule ${g.rule} (chained) matched a field the engine doesn't name; find the field with DevSecOps from the WAF log, or disable the rule.`
                        : `Rule ${g.rule} matched ${g.field}, which a field exclusion can't target; needs a rule override or a code change.`
        }))
        .sort((a, b) => a.env.localeCompare(b.env) || a.policy.localeCompare(b.policy) || b.requests - a.requests || a.rule.localeCompare(b.rule));
    return { rows, blockedRequests, generatedAt: now() };
}

const csvCell = v => {
    const s = Array.isArray(v) ? v.join('; ') : String(v ?? '');
    return /[",\n;]/.test(s) || /^[=+\-@]/.test(s) ? `"${(/^[=+\-@]/.test(s) ? "'" : '') + s.replace(/"/g, '""')}"` : s;
};
function blockedCsv(qs) {
    const { rows } = blockedGroups(qs);
    const cols = [['status', 'Status'], ['env', 'Env'], ['azurePolicy', 'Azure policy'], ['site', 'Host'], ['rule', 'Rule'], ['ruleGroup', 'Rule group'], ['ruleMessage', 'Rule message'],
        ['matchVariable', 'Match variable'], ['field', 'Field'], ['requests', 'Requests'], ['endpoints', 'Endpoints'], ['firstTested', 'First tested'], ['lastTested', 'Last tested'], ['ask', 'Suggested exclusion']];
    return [cols.map(c => c[1]).join(','), ...rows.map(r => cols.map(([k]) => csvCell(r[k])).join(','))].join('\r\n') + '\r\n';
}

/** A saved request and its latest results: under the selected policies, or every policy it was tested against. */
function historyItem(id) {
    const req = db.prepare('SELECT * FROM requests WHERE id = ?').get(id);
    if (!req) throw new Error('Not found');
    const selected = new Set(selectedPolicies().map(p => p.id));
    let runs = db.prepare(`${LATEST_RUNS} AND r.request_id = ? ORDER BY r.policy_id`).all(id).filter(r => getPolicy(r.policy_id));
    if (runs.some(r => selected.has(r.policy_id))) runs = runs.filter(r => selected.has(r.policy_id));
    const results = runs.map(r => JSON.parse(r.result_json));
    return {
        request: { method: req.method, path: req.path, headers: JSON.parse(req.headers_json), body: req.body, label: req.label },
        results, summary: summarize(results)
    };
}

/** Re-runs every saved request against the given policies (default: the selected ones). Engines of unselected policies are started for the run. */
async function rerun(ids) {
    const policies = ids?.length ? ids.map(getPolicy).filter(Boolean) : needPolicies();
    for (const p of policies) await prepare(p);
    const reqs = db.prepare('SELECT * FROM requests').all();
    const counts = Object.fromEntries(policies.map(p => [p.id, { ...brief(getPolicy(p.id)), block: 0, pass: 0, allowed: 0 }]));
    const fresh = policies.map(p => getPolicy(p.id));
    for (const q of reqs) {
        const req = { method: q.method, path: q.path, headers: JSON.parse(q.headers_json), body: q.body, label: q.label, notes: [] };
        const results = await runAll(req, fresh);
        saveRuns(req, results);
        for (const r of results) counts[r.policy.id][r.verdict]++;
    }
    for (const p of fresh) if (!p.selected) await stop(engineOf(p));
    return { count: reqs.length, policies: Object.values(counts) };
}

/** How the verdicts of saved requests differ between policy b (newer) and a (older). */
function diff(newId, oldId) {
    const latestFor = db.prepare('SELECT * FROM runs WHERE request_id = ? AND policy_id = ? ORDER BY id DESC LIMIT 1');
    const out = { newlyBlocked: [], newlyPassing: [], rulesChanged: [], compared: 0 };
    for (const q of db.prepare('SELECT * FROM requests').all()) {
        const a = latestFor.get(q.id, newId);
        const b = latestFor.get(q.id, oldId);
        if (!a || !b) continue;
        out.compared++;
        const ids = r => JSON.parse(r.result_json).managed.map(m => m.id).sort();
        const item = { requestId: q.id, method: q.method, path: q.path, label: q.label, from: b.verdict, to: a.verdict, before: ids(b), after: ids(a) };
        if (a.verdict === 'block' && b.verdict !== 'block') out.newlyBlocked.push(item);
        else if (a.verdict !== 'block' && b.verdict === 'block') out.newlyPassing.push(item);
        else if (item.before.join() !== item.after.join()) out.rulesChanged.push(item);
    }
    return out;
}

// ---------- explain: try safe variants of the matched text ----------
function variantsFor(snippet) {
    const out = [];
    const add = (label, to) => { if (to !== snippet && !out.some(v => v.to === to)) out.push({ label, to }); };
    if (snippet.includes('&')) add('"&" → "and"', snippet.replaceAll('&', 'and'));
    if (/\r?\n/.test(snippet)) add('line break → space', snippet.replace(/\r?\n/g, ' '));
    add('capitalise the word', snippet.replace(/(^|[^\p{L}])(\p{Ll})/u, (_, a, b) => a + b.toUpperCase()));
    add('capitalise every word', snippet.replace(/(^|[^\p{L}])(\p{Ll})/gu, (_, a, b) => a + b.toUpperCase()));
    for (const c of new Set(snippet.replace(/[\p{L}\p{N}\s]/gu, ''))) add(`replace "${c}" with a space`, snippet.replaceAll(c, ' '));
    if (/[<>]/.test(snippet)) add('remove "<" and ">"', snippet.replace(/[<>]/g, ''));
    const all = snippet.replaceAll('&', 'and').replace(/\r?\n/g, ' ').replace(/[;|`$<>]/g, ' ');
    if (out.length > 2) add('all of the above combined ("&" → "and", line breaks and ; | ` $ < > → space)', all);
    add('remove the matched text', '');
    return out;
}

/** Replaces `from` with `to` in every JSON string value (or the raw body / path if not JSON). */
function applyVariant(req, from, to) {
    let hits = 0;
    const walk = v => {
        if (typeof v === 'string' && v.includes(from)) { hits++; return v.replaceAll(from, to); }
        if (Array.isArray(v)) return v.map(walk);
        if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)]));
        return v;
    };
    let body = req.body;
    try { body = JSON.stringify(walk(JSON.parse(req.body))); } catch {
        if (req.body.includes(from)) { hits++; body = req.body.replaceAll(from, to); }
    }
    let path = req.path;
    if (!hits) {
        const decoded = (() => { try { return decodeURIComponent(path); } catch { return path; } })();
        if (decoded.includes(from)) { hits++; path = encodeURI(decoded.replaceAll(from, to)); }
    }
    return hits ? { ...req, body, path } : null;
}

async function explain(input) {
    const policy = input.policyId ? getPolicy(input.policyId) : needPolicies()[0];
    if (!policy) throw new Error('No such policy');
    const req = normalizeRequest(input.request);
    const snippet = input.matched;
    if (!snippet) throw new Error('No matched text to vary.');
    const results = [];
    for (const v of variantsFor(snippet)) {
        const variant = applyVariant(req, snippet, v.to);
        if (!variant) return { snippet, results, note: 'The matched text is not in the body or path (it may come from a header or cookie).' };
        const r = await runTest(variant, policy);
        results.push({ ...v, verdict: r.verdict, score: r.score, stillFires: r.managed.some(m => m.id === input.ruleId && (!input.variable || m.variable === input.variable)), rules: r.managed.map(m => m.id) });
    }
    return { snippet, results, policy: brief(policy) };
}

async function batch(input) {
    const policies = needPolicies();
    const out = [];
    for (const raw of (input.requests ?? []).slice(0, 1000)) {
        try {
            const req = normalizeRequest({ ...raw, label: input.label });
            const results = await runAll(req, policies);
            const summary = summarize(results);
            out.push({
                requestId: saveRuns(req, results), method: req.method, path: req.path, verdict: summary.verdict,
                perPolicy: results.map(r => ({ policyId: r.policy.id, policyName: r.policy.name, verdict: r.verdict, score: r.score, rules: [...r.managed.map(m => m.id), ...(r.customDecision?.action === 'Block' ? [r.customDecision.rule] : [])] }))
            });
        } catch (e) {
            out.push({ method: raw.method, path: raw.path, error: e.message });
        }
    }
    return { results: out, policies: policies.map(brief) };
}

// ---------- http ----------
const readBody = req =>
    new Promise((resolve, reject) => {
        const chunks = [];
        let size = 0;
        req.on('data', c => { size += c.length; if (size > 10e6) reject(new Error('too large')); chunks.push(c); });
        req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    });
const send = (res, code, data, type = 'application/json') => {
    res.writeHead(code, { 'content-type': type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
    res.end(type === 'application/json' ? JSON.stringify(data) : data);
};

const routes = {
    'GET /': (q, res) => send(res, 200, readFileSync(join(ROOT, 'public/index.html')), 'text/html; charset=utf-8'),
    'GET /api/status': async () => {
        const engines = await Promise.all(selectedPolicies().map(async p => ({ ...brief(p), ok: await health(p.port) })));
        return { engines, alertKey: alertKeyAvailable() };
    },
    'GET /api/policies': () => db.prepare('SELECT * FROM policies ORDER BY id DESC').all().map(p => {
        const rep = JSON.parse(p.report_json ?? '{}');
        const rt = JSON.parse(p.runtime_json ?? '{}');
        return {
            ...brief(p), selected: !!p.selected, policyName: p.policy_name, site: rt.site ?? rep.site, port: p.port,
            profileName: rep.profileName ?? PROFILES.crs32.name, exclusions: rep.exclusions?.length ?? null, disabled: rep.disabledCount ?? null, notes: rep.notes ?? [],
            assumed: db.prepare('SELECT COUNT(*) n FROM assumed_exclusions WHERE policy_id = ?').get(p.id).n
        };
    }),
    'POST /api/policies/import': async (q, res, body) => importPolicy(body, q.get('name')),
    'POST /api/policies/select': async (q, res, body) => {
        const { id, selected } = JSON.parse(body);
        return setSelected(id, !!selected);
    },
    'POST /api/policies/rename': (q, res, body) => {
        const { id, name } = JSON.parse(body);
        if (!getPolicy(id)) throw new Error('No such policy');
        db.prepare('UPDATE policies SET name = ? WHERE id = ?').run(String(name ?? '').trim().slice(0, 60) || null, Number(id));
        return brief(getPolicy(id));
    },
    'DELETE /api/policies': q => deletePolicy(Number(q.get('id'))),
    'POST /api/test': async (q, res, body) => {
        const policies = needPolicies();
        const req = normalizeRequest(JSON.parse(body));
        const results = await runAll(req, policies);
        return { requestId: saveRuns(req, results), sent: { method: req.method, path: req.path, headers: req.headers }, summary: summarize(results), results };
    },
    // Decrypts a pasted Slack alert in memory; nothing is stored until the request is tested.
    'POST /api/alert/decrypt': (q, res, body) => {
        const envelope = findEnvelope(JSON.parse(body).text ?? '');
        if (!envelope) throw new Error('No encrypted payload found.');
        return decryptEnvelope(envelope);
    },
    // Temporary local exclusions for a policy, from the blocked rule/field pairs in the current history filter.
    'GET /api/assumed': q => assumedFor(Number(q.get('policy'))),
    'POST /api/assumed': async (q, res, body) => {
        const { policyId, filter = '' } = JSON.parse(body);
        const p = getPolicy(policyId);
        if (!p) throw new Error('No such policy');
        const fq = new URLSearchParams(filter);
        fq.set('policy', String(policyId));
        fq.set('verdict', 'block');
        const ins = db.prepare(`INSERT INTO assumed_exclusions (policy_id, rule, variable, selector, rule_group, rule_message, requests, endpoints_json, created_at)
            VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(policy_id, rule, variable, selector) DO UPDATE SET requests = MAX(requests, excluded.requests), endpoints_json = excluded.endpoints_json`);
        let added = 0;
        for (const g of blockedGroups(fq).rows) {
            if (g.kind !== 'managed' || g.status !== 'blocked' || !/^\d{6}$/.test(g.rule)) continue;
            const wholeRule = !g.matchVariable;
            if (wholeRule && !['(request)', '(field not known)'].includes(g.field)) continue; // e.g. URL path matches: not a body field, leave them
            ins.run(policyId, g.rule, wholeRule ? '' : g.matchVariable, wholeRule ? '' : g.field, g.ruleGroup, g.ruleMessage, g.requests, JSON.stringify(g.endpoints), now());
            added++;
        }
        if (p.selected) await prepare(getPolicy(policyId));
        return { added, total: assumedFor(policyId).length };
    },
    'DELETE /api/assumed': async q => {
        const pid = Number(q.get('policy'));
        if (q.get('id')) db.prepare('DELETE FROM assumed_exclusions WHERE id = ? AND policy_id = ?').run(Number(q.get('id')), pid);
        else db.prepare('DELETE FROM assumed_exclusions WHERE policy_id = ?').run(pid);
        const p = getPolicy(pid);
        if (p?.selected) await prepare(p);
        return { total: assumedFor(pid).length };
    },
    'POST /api/fieldscan': (q, res, body) => startFieldScan(JSON.parse(body || '{}')),
    'GET /api/fieldscan': () => fieldScanState(),
    'GET /api/live-stg/report-status': () => {
        const file = join(DATA, 'reports', 'riqs-live-stg-waf-evidence.json');
        if (!existsSync(file)) return { available: false };
        const report = JSON.parse(readFileSync(file, 'utf8'));
        return { available: true, host: report.host, ...report.summary };
    },
    'GET /api/live-stg/report': (q, res) => {
        const formats = {
            md: ['riqs-live-stg-waf-report.md', 'text/markdown; charset=utf-8'],
            html: ['riqs-live-stg-waf-report.html', 'text/html; charset=utf-8'],
            comment: ['riqs-live-stg-waf-comment.txt', 'text/plain; charset=utf-8'],
            evidence: ['riqs-live-stg-waf-evidence.json', 'application/json; charset=utf-8']
        };
        const entry = formats[q.get('format') ?? 'html'];
        if (!entry || !Array.isArray(entry)) throw new Error('Choose HTML report, comment draft or JSON evidence.');
        const [name, type] = entry;
        const file = join(DATA, 'reports', name);
        if (!existsSync(file)) throw new Error('No saved live STG report is available yet.');
        res.writeHead(200, { 'content-type': type, 'content-disposition': `attachment; filename="${name}"`, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
        res.end(readFileSync(file));
    },
    'POST /api/live-stg/test': (q, res, body) => liveAndSave(JSON.parse(body)),
    'GET /api/live-stg/plan': q => {
        const plan = buildLivePlan(liveEndpoints(), q.get('mode') ?? 'endpoint');
        return { mode: plan.mode, requests: plan.tasks.length, included: plan.included, skipped: plan.skipped };
    },
    'POST /api/live-stg/batch/start': (q, res, body) => startLiveBatch(JSON.parse(body)),
    'GET /api/live-stg/batch': () => liveBatch,
    'POST /api/live-stg/batch/stop': () => { liveStop = true; return { requested: true }; },
    'POST /api/live-stg/batch/resume': (q, res, body) => {
        if (!livePlan || !['paused', 'needs-token'].includes(liveBatch.status)) throw new Error('No paused batch to resume.');
        const { token = '' } = JSON.parse(body);
        workLiveBatch(String(token)).catch(error => { liveBatch.status = 'error'; liveBatch.message = error.message; });
        return liveBatch;
    },
    'GET /api/live-stg/history': q => liveRows(q),
    'GET /api/live-stg/history/report': (q, res) => {
        const { rows } = liveRows(q, q.get('id') ? 1 : 20000);
        if (!rows.length) throw new Error('No matching live STG History rows.');
        const name = q.get('id') ? `riqs-live-request-${Number(q.get('id'))}.md` : 'riqs-live-stg-batch.md';
        res.writeHead(200, { 'content-type': 'text/markdown; charset=utf-8', 'content-disposition': `attachment; filename="${name}"`, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
        res.end(liveHistoryMarkdown(rows));
    },
    'GET /api/fieldscan/payload': q => {
        const report = fieldScanState().report;
        const selector = q.get('field');
        const pattern = PATTERNS.find(p => p.id === q.get('pattern'));
        if (!report || !pattern || !report.fields.some(f => (f.selector ?? f) === selector)) throw new Error('Choose a field and input from the completed scan.');
        const endpoints = report.fields.find(f => f.selector === selector)?.endpoints ?? [];
        const path = q.get('endpoint') || endpoints[0];
        if (!endpoints.includes(path)) throw new Error('Choose an endpoint associated with this field.');
        const endpoint = extractEndpoints(BACKEND_ROOT, { includeScalars: true }).find(e => e.path === path);
        if (!endpoint?.body) throw new Error('Full request shape unavailable for this endpoint. Import a real cURL/HAR request to inspect its full payload.');
        const field = textFields([endpoint.body]).find(f => f.selector === selector);
        if (!field) throw new Error('Field no longer found in the backend or saved request shapes. Run the scan again.');
        const merge = (base, patch) => {
            if (Array.isArray(patch)) return patch.map((value, i) => merge(Array.isArray(base) ? base[i] : undefined, value));
            if (patch && typeof patch === 'object') {
                const out = base && typeof base === 'object' && !Array.isArray(base) ? { ...base } : {};
                for (const [key, value] of Object.entries(patch)) Object.defineProperty(out, key, { value: merge(out[key], value), enumerable: true, writable: true, configurable: true });
                return out;
            }
            return patch;
        };
        return {
            kind: 'Full source-derived sample payload. Placeholder values are synthetic; unresolved or recursive types are null. This is not a captured customer request or the original batched scan body.',
            field: selector, fieldPath: field.path, content: pattern.value,
            method: 'POST', path, headers: { 'content-type': 'application/json' },
            body: merge(endpoint.body, JSON.parse(bodyWith([field], pattern.value))),
            requestType: endpoint.type, unknownTypes: endpoint.unknownTypes, endpoints
        };
    },
    'GET /api/fieldscan.csv': (q, res) => {
        const rep = fieldScanState().report;
        if (!rep) throw new Error('No field scan yet.');
        const cols = [['env', 'Env'], ['azurePolicy', 'Azure policy'], ['policy', 'Policy'], ['rule', 'Rule'], ['ruleMessage', 'Rule message'], ['field', 'Field'], ['patterns', 'Inputs that block'], ['endpoints', 'Endpoints'], ['ask', 'Suggested exclusion']];
        res.writeHead(200, { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': `attachment; filename="waf-field-scan-${rep.finishedAt.slice(0, 10)}.csv"`, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
        res.end('\ufeff' + [cols.map(c => c[1]).join(','), ...rep.rows.map(r => cols.map(([k]) => csvCell(r[k])).join(','))].join('\r\n') + '\r\n');
    },
    'GET /api/history': q => history(q),
    'GET /api/history/blocked': q => blockedGroups(q),
    'GET /api/history/blocked.csv': (q, res) => {
        res.writeHead(200, { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': `attachment; filename="waf-blocked-fields-${now().slice(0, 10)}.csv"`, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
        res.end('\ufeff' + blockedCsv(q));
    },
    'GET /api/history/item': q => historyItem(Number(q.get('id'))),
    'GET /api/history/report': (q, res) => {
        const id = Number(q.get('id'));
        if (!Number.isSafeInteger(id) || id < 1) throw new Error('Choose a valid History row.');
        const format = q.get('format') ?? 'md';
        if (!['md', 'html', 'json'].includes(format)) throw new Error('Choose Markdown, HTML or JSON.');
        const savedAt = db.prepare('SELECT created_at FROM requests WHERE id = ?').get(id)?.created_at;
        const data = { requestId: id, savedAt, exportedAt: now(), source: 'local-baseline-history', ...historyItem(id) };
        const filename = `riqs-request-${id}-report.${format}`;
        res.writeHead(200, { 'content-type': { md: 'text/markdown; charset=utf-8', html: 'text/html; charset=utf-8', json: 'application/json; charset=utf-8' }[format], 'content-disposition': `attachment; filename="${filename}"`, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
        res.end(format === 'md' ? requestMarkdown(data) : format === 'html' ? requestReport(data) : JSON.stringify(data, null, 2));
    },
    'DELETE /api/history': q => {
        const days = Number(q.get('olderThanDays') ?? NaN);
        const id = Number(q.get('id') ?? NaN);
        let n;
        if (!Number.isNaN(id)) n = db.prepare('DELETE FROM requests WHERE id = ?').run(id).changes;
        else if (!Number.isNaN(days)) {
            const cutoff = new Date(Date.now() - days * 864e5).toISOString();
            n = db.prepare('DELETE FROM requests WHERE id NOT IN (SELECT request_id FROM runs WHERE created_at >= ?)').run(cutoff).changes;
        } else throw new Error('Give olderThanDays or id');
        db.exec('DELETE FROM runs WHERE request_id NOT IN (SELECT id FROM requests); VACUUM;');
        return { deleted: n };
    },
    'POST /api/rerun': (q, res, body) => rerun(body ? JSON.parse(body).policies : null),
    'POST /api/explain': (q, res, body) => explain(JSON.parse(body)),
    'POST /api/batch': (q, res, body) => batch(JSON.parse(body)),
    'GET /api/policies/diff': q => {
        const file = id => getPolicy(id)?.file;
        const [a, b] = [file(q.get('a')), file(q.get('b'))];
        if (!a || !b) throw new Error('Pick two imported policies.');
        return diffPolicies(JSON.parse(readFileSync(a, 'utf8')), JSON.parse(readFileSync(b, 'utf8')));
    },
    'GET /api/diff': q => diff(Number(q.get('new')), Number(q.get('old')))
};

createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    if (!/^(127\.0\.0\.1|localhost)(:\d+)?$/.test(req.headers.host ?? '')) return send(res, 403, { error: 'forbidden host' });
    const handler = routes[`${req.method} ${url.pathname}`];
    if (!handler) return send(res, 404, { error: 'not found' });
    try {
        const body = req.method === 'GET' ? '' : await readBody(req);
        const out = await handler(url.searchParams, res, body);
        if (!res.headersSent) send(res, 200, out);
    } catch (e) {
        send(res, 400, { error: e.message });
    }
}).listen(PORT, '127.0.0.1', async () => {
    console.log(`RiQS WAF tester on http://127.0.0.1:${PORT}`);
    await removeLegacyEngine();
    for (const p of selectedPolicies()) {
        try {
            await prepare(p);
            console.log(`engine for ${nameOf(p)} ready on 127.0.0.1:${getPolicy(p.id).port}`);
        } catch (e) {
            console.error(`Engine for ${nameOf(p)} not available: ${e.message}. Is Docker running? (colima start)`);
        }
    }
});

// CLI: node server.js --import <export.json> [--name <name>]  (imports and selects, then keeps serving)
const i = process.argv.indexOf('--import');
const n = process.argv.indexOf('--name');
if (i > 0) importPolicy(readFileSync(process.argv[i + 1], 'utf8'), n > 0 ? process.argv[n + 1] : null).then(r => console.log('Imported', r.label), e => console.error(e.message));
