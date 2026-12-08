// Talks to the ModSecurity container: sends one request at a time, reads its JSON audit-log entry.
import { request as httpRequest } from 'node:http';
import { randomUUID } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { openSync, readSync, closeSync, statSync, writeFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const run = promisify(execFile);
const ENGINES = { prod: { port: 8932, service: 'waf-prod' } };
const SCORE = { CRITICAL: 5, ERROR: 4, WARNING: 3, NOTICE: 2 };
// Rules the local image adds that Azure has as "General" (block) vs. ones that exist only locally.
const GENERAL_BLOCK = new Set(['200002', '200003', '200004']);
const LOCAL_ONLY = new Set(['200005', '200006', '200007']);

const logFile = env => join(ROOT, 'data/logs', env, 'audit.jsonl');
const compose = (...args) => run('docker', ['compose', ...args], { cwd: ROOT, timeout: 60_000 });

let queue = Promise.resolve();
const serial = fn => (queue = queue.then(fn, fn));

function send(env, req, id) {
    const { port } = ENGINES[env];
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
    // "Matched Data: <snippet> found within <VAR>: <full value>"
    const parts = data.match(/^Matched Data: ([\s\S]*?) found within [A-Z_]+(?::[^:]*)?: ([\s\S]*)$/);
    return {
        id,
        msg: field(m, 'msg') ?? '',
        severity: field(m, 'severity') ?? '',
        file: (field(m, 'file') ?? '').split('/').pop(),
        line: Number(field(m, 'line') ?? 0),
        variable: m.match(/ at ([A-Z_]+(?::[^ ]+?)?)\. \[/)?.[1] ?? '',
        data,
        matched: parts?.[1] ?? null,
        value: parts?.[2] ?? null
    };
}

/** Runs one request through the engine; returns parsed matches. */
export function inspect(env, req) {
    return serial(async () => {
        const file = logFile(env);
        const offset = existsSync(file) ? statSync(file).size : 0;
        const id = randomUUID();
        await send(env, req, id);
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

export async function validateConfig(env) {
    try {
        await compose('exec', '-T', ENGINES[env].service, 'httpd', '-t');
        return { ok: true };
    } catch (e) {
        return { ok: false, error: (e.stderr || e.message).toString().slice(-2000) };
    }
}

/** Stop, clear logs (Apache doesn't append, so truncating a live log leaves gaps), start, wait for health. */
export async function restart(env) {
    const { service, port } = ENGINES[env];
    await compose('stop', '-t', '2', service);
    for (const f of ['audit.jsonl', 'error.log']) writeFileSync(join(ROOT, 'data/logs', env, f), '');
    await compose('up', '-d', service);
    for (let i = 0; i < 60; i++) {
        if (await health(port)) return true;
        await new Promise(r => setTimeout(r, 500));
    }
    throw new Error('Engine did not become healthy after restart');
}

export function health(port = ENGINES.prod.port) {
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

/** Starts the engine container if it isn't answering. */
export async function ensureUp(env = 'prod') {
    if (await health(ENGINES[env].port)) return 'running';
    await compose('up', '-d', ENGINES[env].service);
    for (let i = 0; i < 60; i++) {
        if (await health(ENGINES[env].port)) return 'started';
        await new Promise(r => setTimeout(r, 500));
    }
    throw new Error('Engine did not start');
}
