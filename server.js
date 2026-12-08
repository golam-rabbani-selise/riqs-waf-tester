// waf-tester: local server. Node 24 built-ins only. Binds to 127.0.0.1.
import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync, writeFileSync, mkdirSync, existsSync, chmodSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generate, normalizeExport, sha256, buildCrsIndex, diffPolicies, CRS_VERSION } from './lib/policy.js';
import { evaluateCustomRules } from './lib/custom-rules.js';
import { inspect, validateConfig, restart, health, ensureUp } from './lib/engine.js';
import { findEnvelope, decryptEnvelope, alertKeyAvailable } from './lib/alert.js';

const ROOT = dirname(fileURLToPath(import.meta.url));
const DATA = join(ROOT, 'data');
const PORT = Number(process.env.PORT ?? 7932);
const ENV = 'prod';
const CRS = buildCrsIndex();

for (const d of ['', 'policies/prod', 'engine/prod', 'logs/prod']) mkdirSync(join(DATA, d), { recursive: true });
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
  PRAGMA foreign_keys = ON;
`);

const now = () => new Date().toISOString();
const activePolicy = () => db.prepare('SELECT * FROM policies WHERE env = ? AND active = 1').get(ENV);
const isoDay = s => { const d = new Date(String(s ?? '').replace(/,/g, '').replace(/ UTC$/, 'Z')); return Number.isNaN(d.getTime()) ? null : d.toISOString().slice(0, 10); };
const label = p => `${p.env} · ${isoDay(p.read_from_azure) ?? p.imported_at.slice(0, 10)} · ${p.etag.slice(0, 8)} · sha ${p.sha256.slice(0, 8)}`;

// ---------- policies ----------
async function activate(policy) {
    const json = JSON.parse(readFileSync(policy.file, 'utf8'));
    const out = generate(json, String(policy.id), CRS);
    const dir = join(DATA, 'engine', ENV);
    const previous = Object.fromEntries(Object.keys(out.files).map(f => [f, existsSync(join(dir, f)) ? readFileSync(join(dir, f), 'utf8') : '']));
    for (const [f, text] of Object.entries(out.files)) writeFileSync(join(dir, f), text);
    const check = await validateConfig(ENV);
    if (!check.ok) {
        for (const [f, text] of Object.entries(previous)) writeFileSync(join(dir, f), text);
        throw new Error(`Engine rejected the generated config; previous policy kept.\n${check.error}`);
    }
    await restart(ENV);
    const probe = await inspect(ENV, { method: 'GET', path: '/', host: out.runtime.site, headers: { 'user-agent': 'waf-tester', accept: '*/*' }, body: '' });
    if (probe.policyMarker !== String(policy.id)) throw new Error(`Engine reports policy ${probe.policyMarker}, expected ${policy.id}`);
    db.prepare('UPDATE policies SET active = (id = ?) WHERE env = ?').run(policy.id, ENV);
    db.prepare('UPDATE policies SET report_json = ?, runtime_json = ? WHERE id = ?').run(JSON.stringify(out.report), JSON.stringify(out.runtime), policy.id);
    return out.report;
}

async function importPolicy(text) {
    const json = JSON.parse(text);
    const meta = normalizeExport(json);
    const hash = sha256(text);
    let row = db.prepare('SELECT * FROM policies WHERE sha256 = ?').get(hash);
    if (!row) {
        const stamp = now().replace(/[-:]/g, '').slice(0, 13).replace('T', '-');
        const file = join(DATA, 'policies', ENV, `${stamp}_${meta.etag.slice(0, 8)}_${hash.slice(0, 8)}.json`);
        writeFileSync(file, text, { mode: 0o600 });
        const r = db.prepare('INSERT INTO policies (env, imported_at, read_from_azure, policy_name, etag, sha256, file) VALUES (?,?,?,?,?,?,?)')
            .run(ENV, now(), meta.readFromAzure, meta.policyName, meta.etag, hash, file);
        row = db.prepare('SELECT * FROM policies WHERE id = ?').get(r.lastInsertRowid);
    }
    const report = await activate(row);
    return { id: row.id, label: label(row), report, existed: !!row.report_json };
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
    const full = { ...req, host: runtime.site, headers: { ...req.headers, host: runtime.site } };
    const custom = evaluateCustomRules(runtime.customRules, full);
    const engine = await inspect(ENV, { ...req, host: runtime.site });
    const notes = [...req.notes];
    if (engine.policyMarker !== String(policy.id)) notes.push(`Engine ran policy ${engine.policyMarker}, not ${policy.id}. Re-activate the policy.`);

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
            link: crs ? `https://github.com/coreruleset/coreruleset/blob/v${CRS_VERSION}/rules/${crs.file}#L${crs.line}` : null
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
    if (custom.results.some(r => r.status === 'ambiguous') || managed.some(m => /^9(11|20)/.test(m.id))) confidence = 'medium';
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
        notes, families: [...families].sort(), policy: { id: policy.id, label: label(policy) }
    };
}

/** ModSecurity arg name (arrays repeat the parent key) -> Azure dotted selector. */
const azureSelector = name => name.split('.').filter((s, i, a) => !(i > 0 && s === a[i - 1]) && s !== 'array').join('.');

function saveRun(req, result) {
    const hash = sha256(JSON.stringify([ENV, req.method, req.path, req.headers, req.body]));
    let row = db.prepare('SELECT id FROM requests WHERE req_hash = ?').get(hash);
    if (!row) {
        const r = db.prepare('INSERT INTO requests (created_at, env, method, path, endpoint, headers_json, body, req_hash, label) VALUES (?,?,?,?,?,?,?,?,?)')
            .run(now(), ENV, req.method, req.path, endpointOf(req.path), JSON.stringify(req.headers), req.body, hash, req.label);
        row = { id: r.lastInsertRowid };
    } else if (req.label) db.prepare('UPDATE requests SET label = ? WHERE id = ?').run(req.label, row.id);
    db.prepare('INSERT INTO runs (request_id, policy_id, created_at, verdict, score, threshold, families, confidence, result_json) VALUES (?,?,?,?,?,?,?,?,?)')
        .run(row.id, result.policy.id, now(), result.verdict, result.score, result.threshold, `,${result.families.join(',')},`, result.confidence, JSON.stringify(result));
    return Number(row.id);
}

// ---------- history ----------
const LATEST = `SELECT r.*, q.method, q.path, q.endpoint, q.label, q.body, p.etag, p.read_from_azure, p.imported_at, p.sha256, p.env AS penv
  FROM runs r JOIN requests q ON q.id = r.request_id JOIN policies p ON p.id = r.policy_id
  WHERE r.id = (SELECT MAX(id) FROM runs WHERE request_id = q.id)`;

function history(qs) {
    const where = [];
    const args = [];
    if (qs.get('family')) { where.push('r.families LIKE ?'); args.push(`%,${qs.get('family')},%`); }
    if (qs.get('verdict')) { where.push('r.verdict = ?'); args.push(qs.get('verdict')); }
    if (qs.get('endpoint')) { where.push('q.endpoint = ?'); args.push(qs.get('endpoint')); }
    if (qs.get('policy')) { where.push('r.policy_id = ?'); args.push(Number(qs.get('policy'))); }
    if (qs.get('from')) { where.push('r.created_at >= ?'); args.push(qs.get('from')); }
    if (qs.get('to')) { where.push('r.created_at <= ?'); args.push(qs.get('to') + 'T23:59:59'); }
    if (qs.get('q')) { where.push('(q.path LIKE ? OR q.body LIKE ? OR q.label LIKE ?)'); args.push(...Array(3).fill(`%${qs.get('q')}%`)); }
    const sql = `${LATEST}${where.length ? ' AND ' + where.join(' AND ') : ''} ORDER BY r.id DESC LIMIT ?`;
    const rows = db.prepare(sql).all(...args, Number(qs.get('limit') ?? 200));
    const endpoints = db.prepare('SELECT DISTINCT endpoint FROM requests ORDER BY endpoint').all().map(r => r.endpoint);
    return {
        rows: rows.map(r => {
            const res = JSON.parse(r.result_json);
            return {
                requestId: r.request_id, created_at: r.created_at, method: r.method, path: r.path, endpoint: r.endpoint, label: r.label,
                verdict: r.verdict, score: r.score, confidence: r.confidence, policyId: r.policy_id,
                rules: [...res.managed.map(m => m.id), ...res.custom.filter(c => c.status === 'matched' && c.action !== 'Log').map(c => c.name)],
                bodyPreview: (r.body ?? '').slice(0, 120)
            };
        }),
        endpoints
    };
}

async function rerun() {
    const policy = activePolicy();
    const reqs = db.prepare('SELECT * FROM requests WHERE env = ?').all(ENV);
    for (const q of reqs) {
        const req = { method: q.method, path: q.path, headers: JSON.parse(q.headers_json), body: q.body, label: q.label, notes: [] };
        saveRun(req, await runTest(req, policy));
    }
    const prev = db.prepare('SELECT id FROM policies WHERE env = ? AND id <> ? ORDER BY id DESC').get(ENV, policy.id);
    return { count: reqs.length, newPolicy: policy.id, oldPolicy: prev?.id ?? null };
}

function diff(newId, oldId) {
    const latestFor = db.prepare('SELECT * FROM runs WHERE request_id = ? AND policy_id = ? ORDER BY id DESC LIMIT 1');
    const out = { newlyBlocked: [], newlyPassing: [], rulesChanged: [] };
    for (const q of db.prepare('SELECT * FROM requests WHERE env = ?').all(ENV)) {
        const a = latestFor.get(q.id, newId);
        const b = latestFor.get(q.id, oldId);
        if (!a || !b) continue;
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
    const policy = activePolicy();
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
    return { snippet, results };
}

async function batch(input) {
    const policy = activePolicy();
    if (!policy) throw new Error('Import a policy first.');
    const out = [];
    for (const raw of (input.requests ?? []).slice(0, 1000)) {
        try {
            const req = normalizeRequest({ ...raw, label: input.label });
            const r = await runTest(req, policy);
            out.push({ requestId: saveRun(req, r), method: req.method, path: req.path, verdict: r.verdict, score: r.score, rules: [...r.managed.map(m => m.id), ...(r.customDecision?.action === 'Block' ? [r.customDecision.rule] : [])] });
        } catch (e) {
            out.push({ method: raw.method, path: raw.path, error: e.message });
        }
    }
    return { results: out };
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
        const p = activePolicy();
        return { engine: await health(), alertKey: alertKeyAvailable(), policy: p ? { id: p.id, label: label(p), report: JSON.parse(p.report_json ?? '{}') } : null, crs: CRS_VERSION };
    },
    'GET /api/policies': () => db.prepare('SELECT * FROM policies ORDER BY id DESC').all().map(p => ({ id: p.id, label: label(p), active: !!p.active, name: p.policy_name })),
    'POST /api/policies/import': async (q, res, body) => importPolicy(body),
    'POST /api/policies/activate': async (q, res, body) => {
        const p = db.prepare('SELECT * FROM policies WHERE id = ?').get(Number(JSON.parse(body).id));
        if (!p) throw new Error('No such policy');
        return { report: await activate(p) };
    },
    'POST /api/test': async (q, res, body) => {
        const policy = activePolicy();
        if (!policy) throw new Error('Import a policy first.');
        const req = normalizeRequest(JSON.parse(body));
        const result = await runTest(req, policy);
        return { ...result, requestId: saveRun(req, result), sent: { method: req.method, path: req.path, headers: req.headers } };
    },
    // Decrypts a pasted Slack alert in memory; nothing is stored until the request is tested.
    'POST /api/alert/decrypt': (q, res, body) => {
        const envelope = findEnvelope(JSON.parse(body).text ?? '');
        if (!envelope) throw new Error('No encrypted payload found.');
        return decryptEnvelope(envelope);
    },
    'GET /api/history': q => history(q),
    'GET /api/history/item': q => {
        const r = db.prepare(`${LATEST} AND q.id = ?`).get(Number(q.get('id')));
        if (!r) throw new Error('Not found');
        const req = db.prepare('SELECT * FROM requests WHERE id = ?').get(r.request_id);
        return { request: { method: req.method, path: req.path, headers: JSON.parse(req.headers_json), body: req.body, label: req.label }, result: JSON.parse(r.result_json) };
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
    'POST /api/rerun': () => rerun(),
    'POST /api/explain': (q, res, body) => explain(JSON.parse(body)),
    'POST /api/batch': (q, res, body) => batch(JSON.parse(body)),
    'GET /api/policies/diff': q => {
        const file = id => db.prepare('SELECT file FROM policies WHERE id = ?').get(Number(id))?.file;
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
}).listen(PORT, '127.0.0.1', () => {
    console.log(`waf-tester on http://127.0.0.1:${PORT}`);
    ensureUp(ENV).then(s => console.log(`engine ${s}`), e => console.error(`Engine not available: ${e.message}. Is Docker running? (colima start)`));
});

// CLI: node server.js --import <export.json>  (imports, activates, then keeps serving)
const i = process.argv.indexOf('--import');
if (i > 0) importPolicy(readFileSync(process.argv[i + 1], 'utf8')).then(r => console.log('Imported', r.label), e => console.error(e.message));
