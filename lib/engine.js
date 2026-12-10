// Runs one ModSecurity container per policy ("engine"), sends one request at a time to each, reads its JSON audit-log entry.
import { request as httpRequest } from 'node:http';
import { randomUUID } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { openSync, readSync, closeSync, statSync, writeFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const run = promisify(execFile);
// ModSecurity v2.9 on Apache. The image ships CRS 3.3.10; each engine mounts the CRS its policy needs over it.
export const IMAGE = 'owasp/modsecurity-crs:3.3.10-apache-202611300311-lts@sha256:578e4244fbb1aa7289f26ac0d5a29a06eae77021b4cd9d7ab8b183fd63a96649';
const SCORE = { CRITICAL: 5, ERROR: 4, WARNING: 3, NOTICE: 2 };
// Rules the local image adds that Azure has as "General" (block) vs. ones that exist only locally.
const GENERAL_BLOCK = new Set(['200002', '200003', '200004']);
const LOCAL_ONLY = new Set(['200005', '200006', '200007']);
// Container names carry the server port, so a second tester copy on another port doesn't clash.
const PREFIX = `waf-tester-${process.env.PORT ?? 7932}-p`;

/** An engine is one policy's container: { id, port, crsVersion }. */
export const engineDir = id => join(ROOT, 'data/engine', `p${id}`);
const logDir = id => join(ROOT, 'data/logs', `p${id}`);
const logFile = id => join(logDir(id), 'audit.jsonl');
const containerName = id => `${PREFIX}${id}`;
const docker = (...args) => run('docker', args, { cwd: ROOT, timeout: 60_000 });

const queues = new Map();
const serial = (id, fn) => {
    const next = (queues.get(id) ?? Promise.resolve()).then(fn, fn);
    queues.set(id, next.catch(() => {}));
    return next;
};

function send(engine, req, id) {
    const { port } = engine;
    const body = Buffer.from(req.body ?? '', 'utf8');
    const headers = { ...req.headers, host: req.host, 'x-wt-id': id, 'content-length': body.length };
    return new Promise((resolve, reject) => {
        const r = httpRequest({ host: '127.0.0.1', port, method: req.method, path: req.path, headers, timeout: 10_000 }, res => {
            res.resume();
            res.on('end', () => resolve(res.statusCode));
        });
        r.on('error', reject);
        r.on('timeout', () => r.destroy(new Error('engine timeout')));
        r.end(body);
    });
}

/** Reads audit-log bytes from offset; Apache writes at offsets, so strip NULs from any earlier truncation. */
function readFrom(file, offset) {
    const size = statSync(file).size;
    if (size <= offset) return '';
    const buf = Buffer.alloc(size - offset);
    const fd = openSync(file, 'r');
    readSync(fd, buf, 0, buf.length, offset);
    closeSync(fd);
    return buf.toString('utf8').replaceAll('\0', '');
}

const field = (m, name) => m.match(new RegExp(`\\[${name} "((?:[^"\\\\]|\\\\.)*)"\\]`))?.[1];

// ModSecurity escapes non-printable bytes as \xHH and quotes/backslashes with a backslash.
const unescape = s => s.replace(/\\x([0-9a-f]{2})|\\(.)/gi, (_, hex, ch) => (hex ? String.fromCharCode(parseInt(hex, 16)) : ch));

export function parseMessage(m) {
    const id = field(m, 'id');
    const data = unescape(field(m, 'data') ?? '');
    // "Matched Data: <snippet> found within <VAR>: <full value>". Chained rules (931130) report it via a TX copy: TX:rfi_parameter_ARGS:name.
    const parts = data.match(/^Matched Data: ([\s\S]*?) found within (?:TX:[a-z_]*?)?[A-Z_]+(?::[^:]*)?: ([\s\S]*)$/);
    let variable = m.match(/ at ([A-Z_]+(?::[^ ]+?)?)\. \[/)?.[1] ?? '';
    // Chained and libinjection rules (931130, 932200, 942100) don't name the field in "at ..."; the logdata does.
    if (!variable || /^(TX|MATCHED_VAR)/.test(variable)) {
        variable = data.match(/ found within (?:TX:[a-z_]*?)?((?:ARGS_NAMES|ARGS|REQUEST_HEADERS_NAMES|REQUEST_HEADERS|REQUEST_COOKIES_NAMES|REQUEST_COOKIES|REQUEST_FILENAME|REQUEST_URI)(?::[^:]*)?): /)?.[1] ?? variable;
    }
    return {
        id,
        msg: field(m, 'msg') ?? '',
        severity: field(m, 'severity') ?? '',
        file: (field(m, 'file') ?? '').split('/').pop(),
        line: Number(field(m, 'line') ?? 0),
        variable,
        data,
        matched: parts?.[1] ?? null,
        value: parts?.[2] ?? null
    };
}

/** Runs one request through a policy's engine; returns parsed matches. Requests to one engine run one at a time. */
export function inspect(engine, req) {
    return serial(engine.id, async () => {
        const file = logFile(engine.id);
        const offset = existsSync(file) ? statSync(file).size : 0;
        const id = randomUUID();
        await send(engine, req, id);
        for (let i = 0; i < 60; i++) {
            const text = readFrom(file, offset);
            // Only complete lines: Apache may still be writing the last one.
            for (const line of text.split('\n').slice(0, -1)) {
                if (!line.includes(id)) continue;
                const entry = JSON.parse(line);
                const messages = (entry.audit_data?.messages ?? []).map(parseMessage);
                return summarize(messages);
            }
            await new Promise(r => setTimeout(r, 50));
        }
        throw new Error('Engine did not log the request (is the container running?)');
    });
}

function summarize(messages) {
    const marker = messages.find(m => m.id === '9999001');
    const policyMarker = marker?.msg.replace('wt-policy ', '') ?? null;
    const engineTotal = Number(messages.find(m => m.id === '949110')?.msg.match(/Total Score: (\d+)/)?.[1] ?? 0);
    const matches = messages
        .filter(m => m.id && !['9999001', '949110', '980130'].includes(m.id))
        .map(m => ({
            ...m,
            score: GENERAL_BLOCK.has(m.id) || LOCAL_ONLY.has(m.id) ? 0 : (SCORE[m.severity] ?? 0),
            general: GENERAL_BLOCK.has(m.id),
            localOnly: LOCAL_ONLY.has(m.id)
        }));
    return { policyMarker, engineTotal, matches };
}

async function running(id) {
    try {
        const { stdout } = await docker('inspect', '-f', '{{.State.Running}}', containerName(id));
        return stdout.trim() === 'true';
    } catch {
        return false;
    }
}

/** Last lines of the engine's Apache error log, for config errors. */
const errorTail = id => {
    const f = join(logDir(id), 'error.log');
    return existsSync(f) ? readFileSync(f, 'utf8').replaceAll('\0', '').split('\n').filter(l => /error|emerg|alert|crit/i.test(l)).slice(-15).join('\n') : '';
};

/** Checks the generated config in the running engine (the files are mounted, so new files are seen before a restart). */
export async function validateConfig(engine) {
    if (!(await running(engine.id))) return { ok: true, skipped: true };
    try {
        await docker('exec', containerName(engine.id), 'httpd', '-t');
        return { ok: true };
    } catch (e) {
        return { ok: false, error: (e.stderr || e.message).toString().slice(-2000) };
    }
}

/** (Re)creates the engine's container with fresh logs, then waits until it answers. */
export async function restart(engine) {
    const { id, port, crsVersion } = engine;
    mkdirSync(logDir(id), { recursive: true });
    await docker('rm', '-f', containerName(id)).catch(() => {});
    // Apache doesn't append, so truncating a live log would leave gaps: clear while stopped.
    for (const f of ['audit.jsonl', 'error.log']) writeFileSync(join(logDir(id), f), '');
    const env = {
        MANUAL_MODE: '1', MODSEC_RULE_ENGINE: 'DetectionOnly', MODSEC_AUDIT_ENGINE: 'On', MODSEC_AUDIT_LOG: '/var/log/wt/audit.jsonl',
        MODSEC_AUDIT_LOG_FORMAT: 'JSON', MODSEC_AUDIT_LOG_TYPE: 'Serial', MODSEC_AUDIT_LOG_PARTS: 'ABHZ', MODSEC_RESP_BODY_ACCESS: 'Off',
        ERRORLOG: '/var/log/wt/error.log', ACCESSLOG: '/dev/null', BACKEND: 'http://127.0.0.1:1', PROXY_TIMEOUT: '2',
        // The image refuses bodies with 1000+ arguments (rules 200002/200007). Azure has no such cap, and a large case has
        // several thousand JSON keys, so the cap would report blocks Azure doesn't make.
        MODSEC_ARGUMENTS_LIMIT: '1000000'
    };
    await docker('run', '-d', '--name', containerName(id), '--label', 'waf-tester=1',
        '--restart', 'unless-stopped',
        '--log-driver', 'none', // keep payloads out of Docker's logs
        '-p', `127.0.0.1:${port}:8080`,
        ...Object.entries(env).flatMap(([k, v]) => ['-e', `${k}=${v}`]),
        '-v', `${join(ROOT, 'vendor', `crs-${crsVersion}`)}:/opt/owasp-crs:ro`,
        '-v', `${join(engineDir(id), 'setup.conf')}:/etc/modsecurity.d/setup.conf:ro`,
        '-v', `${engineDir(id)}:/etc/modsecurity.d/active:ro`,
        '-v', `${logDir(id)}:/var/log/wt`,
        IMAGE);
    for (let i = 0; i < 60; i++) {
        if (await health(port)) return true;
        if (i > 4 && !(await running(id))) break;
        await new Promise(r => setTimeout(r, 500));
    }
    throw new Error(`Engine for policy ${id} did not start.${errorTail(id) ? '\n' + errorTail(id) : ''}`);
}

/** Stops and removes a policy's engine. */
export async function stop(engine) {
    await docker('rm', '-f', containerName(engine.id)).catch(() => {});
}

export function health(port) {
    return new Promise(resolve => {
        const r = httpRequest({ host: '127.0.0.1', port, path: '/healthz', timeout: 1500 }, res => {
            res.resume();
            resolve(res.statusCode === 200);
        });
        r.on('error', () => resolve(false));
        r.on('timeout', () => { r.destroy(); resolve(false); });
        r.end();
    });
}

/** Starts the engine if it isn't answering (container stopped or gone). */
export async function ensureUp(engine) {
    if (await health(engine.port)) return 'running';
    if (await running(engine.id)) {
        for (let i = 0; i < 20; i++) {
            await new Promise(r => setTimeout(r, 500));
            if (await health(engine.port)) return 'running';
        }
    }
    await restart(engine);
    return 'started';
}

/** Removes containers left by older versions of the tester (single docker-compose engine). */
export async function removeLegacyEngine() {
    await docker('rm', '-f', 'waf-tester-waf-prod-1').catch(() => {});
}
