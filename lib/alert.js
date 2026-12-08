// Decrypts the "Encrypted payload" of a frontend WAF block Slack alert (IPEXAUDIT-2238), locally.
// Same envelope as scripts/decrypt-waf-payload.mjs in the frontend repo: RSA-OAEP-256 wrapped AES-256-GCM key;
// v2 plaintext is gzip-compressed, v1 (first release) is not.
import { createDecipheriv, createPrivateKey, constants, privateDecrypt } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
/** WAF_ALERT_KEY=<path to private .pem>, else ../Keys/waf-alert-private.pem next to this folder. */
export const alertKeyPath = () => process.env.WAF_ALERT_KEY ?? join(ROOT, '../Keys/waf-alert-private.pem');
export const alertKeyAvailable = () => existsSync(alertKeyPath());

/**
 * Finds the envelope in pasted Slack text. New alerts tag each chunk `wafp <alert id> <n>/<total> <data>` and may
 * span several messages: all chunks are joined in order, whatever else was pasted around them.
 * Older alerts have untagged code blocks: base64 has no "}", so the envelope ends at the first "}" after `{"v":`.
 */
export function findEnvelope(text) {
    const raw = String(text).replace(/```/g, ' ');
    // Slack can copy consecutive code blocks with nothing between them, so a chunk also ends where the next tag starts.
    const found = [...raw.matchAll(/wafp ([a-z0-9]+) (\d+)\/(\d+) (\S+?)(?=wafp [a-z0-9]+ \d+\/\d+ |\s|$)/g)];
    if (found.length) return JSON.parse(stitch(found));
    const compact = raw.replace(/\s/g, '');
    const start = compact.search(/\{"v":\d/);
    if (start < 0) return null;
    const end = compact.indexOf('}', start);
    if (end < 0) throw new Error('The encrypted payload is cut off. Copy every code block of the alert, in order.');
    try {
        return JSON.parse(compact.slice(start, end + 1));
    } catch {
        throw new Error('The encrypted payload is incomplete. Copy every code block of the alert, in order.');
    }
}

function stitch(found) {
    const ids = [...new Set(found.map(m => m[1]))];
    if (ids.length > 1) throw new Error(`The paste has chunks of ${ids.length} different alerts (${ids.join(', ')}). Paste one alert at a time.`);
    const total = Number(found[0][3]);
    const chunks = new Map(found.map(m => [Number(m[2]), m[4]]));
    const missing = Array.from({ length: total }, (_, i) => i + 1).filter(n => !chunks.has(n));
    if (missing.length) {
        const messages = [...new Set(missing.map(n => Math.ceil(n / 10)))];
        throw new Error(`Alert ${ids[0]}: chunk(s) ${missing.join(', ')} of ${total} missing (message ${messages.join(', ')} of the alert). Copy every message of the alert.`);
    }
    return Array.from({ length: total }, (_, i) => chunks.get(i + 1)).join('');
}

export function decryptEnvelope(envelope) {
    if (![1, 2].includes(envelope.v) || envelope.alg !== 'RSA-OAEP-256+A256GCM') throw new Error(`Unsupported envelope (v=${envelope.v}, alg=${envelope.alg}).`);
    const path = alertKeyPath();
    if (!existsSync(path)) throw new Error(`No private key at ${path}. Start the tester with WAF_ALERT_KEY=/path/to/waf-alert-private.pem, or paste the decrypted output instead.`);
    let aesKey;
    try {
        aesKey = privateDecrypt(
            { key: createPrivateKey(readFileSync(path)), padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
            Buffer.from(envelope.key, 'base64')
        );
    } catch {
        throw new Error(`This payload was encrypted for key "${envelope.kid}", which doesn't match the private key at ${path}.`);
    }
    const sealed = Buffer.from(envelope.ct, 'base64');
    const decipher = createDecipheriv('aes-256-gcm', aesKey, Buffer.from(envelope.iv, 'base64'));
    decipher.setAuthTag(sealed.subarray(sealed.length - 16));
    let plain;
    try {
        const opened = Buffer.concat([decipher.update(sealed.subarray(0, sealed.length - 16)), decipher.final()]);
        plain = (envelope.zip === 'gzip' ? gunzipSync(opened) : opened).toString('utf8');
    } catch {
        throw new Error('The payload is damaged (integrity check failed). Copy the code blocks again.');
    }
    return { kid: envelope.kid, payload: JSON.parse(plain) };
}
