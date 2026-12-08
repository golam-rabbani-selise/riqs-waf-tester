import { test } from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';
import { generateKeyPairSync, publicEncrypt, createCipheriv, randomBytes, constants } from 'node:crypto';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { findEnvelope, decryptEnvelope } from '../lib/alert.js';

const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const keyFile = join(mkdtempSync(join(tmpdir(), 'wt-')), 'k.pem');
writeFileSync(keyFile, privateKey.export({ type: 'pkcs8', format: 'pem' }));
process.env.WAF_ALERT_KEY = keyFile;

function seal(payload, v = 2) {
    const aes = randomBytes(32), iv = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', aes, iv);
    const plain = Buffer.from(JSON.stringify(payload));
    const ct = Buffer.concat([c.update(v === 2 ? gzipSync(plain) : plain), c.final(), c.getAuthTag()]);
    const key = publicEncrypt({ key: publicKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, aes);
    return JSON.stringify({ v, kid: 'test', alg: 'RSA-OAEP-256+A256GCM', ...(v === 2 ? { zip: 'gzip' } : {}), key: key.toString('base64'), iv: iv.toString('base64'), ct: ct.toString('base64') });
}
const payload = { method: 'POST', url: '/api/x', body: '{"Remarks":"a & more b"}' };

test('finds an envelope split over Slack code blocks inside the whole message', () => {
    const env = seal(payload);
    const text = 'WAF block\nFields\nRemarks · 9 · &\nEncrypted payload\n' + env.match(/.{1,100}/g).map(c => '```' + c + '```').join('\n');
    assert.deepEqual(decryptEnvelope(findEnvelope(text)), { kid: 'test', payload });
});

test('still opens first-release (v1, uncompressed) alerts', () => {
    assert.deepEqual(decryptEnvelope(findEnvelope(seal(payload, 1))), { kid: 'test', payload });
});

const tagged = (env, id = 'abc123', size = 200) => {
    const parts = env.match(new RegExp(`.{1,${size}}`, 'g'));
    return parts.map((p, i) => `wafp ${id} ${i + 1}/${parts.length} ${p}`);
};

test('stitches tagged chunks from several messages pasted in any order', () => {
    const chunks = tagged(seal(payload));
    const text = [chunks.slice(5), 'WAF block (continued)\nEncrypted payload', chunks.slice(0, 5)].flat().reverse().map(c => '```' + c + '```').join('\n');
    assert.deepEqual(decryptEnvelope(findEnvelope(text)), { kid: 'test', payload });
});

test('stitches chunks that Slack copied with nothing between them', () => {
    assert.deepEqual(decryptEnvelope(findEnvelope(tagged(seal(payload)).join(''))), { kid: 'test', payload });
});

test('names the missing chunks and refuses chunks of two alerts', () => {
    const chunks = tagged(seal(payload));
    assert.throws(() => findEnvelope(chunks.filter((_, i) => i !== 2).join('\n')), /chunk\(s\) 3 of/);
    assert.throws(() => findEnvelope([...chunks, ...tagged(seal(payload), 'zzz999')].join('\n')), /2 different alerts/);
});

test('reports a cut-off envelope and text without one', () => {
    assert.throws(() => findEnvelope(seal(payload).slice(0, -20)), /cut off/);
    assert.equal(findEnvelope('{"method":"POST"}'), null);
});

test('reports a damaged payload', () => {
    const e = JSON.parse(seal(payload));
    e.ct = Buffer.from(Buffer.from(e.ct, 'base64').map((b, i) => (i === 0 ? b ^ 1 : b))).toString('base64');
    assert.throws(() => decryptEnvelope(e), /damaged/);
});
