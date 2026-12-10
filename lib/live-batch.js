import { textFields, bodyWith } from './fieldscan.js';
import { reportFieldValues, reportCode } from './report-fields.js';

// Names alone cannot prove safety; these explicit exclusions remove destructive/external side-effect actions.
export function liveBatchSkip(endpoint) {
    const action = endpoint.path.split('/').pop();
    if (/delete|remove|purge|reset|drop|truncate|destroy|send|email|sms|notif|payment|refund|charge|invoice|subscription|migrat|import|sync|execute|publish|sign/i.test(action)) return 'Destructive or external side-effect action; run individually after review.';
    if (!endpoint.body || typeof endpoint.body !== 'object') return 'No usable source-derived request body.';
    return null;
}
export function mergePayload(base, patch) {
    if (Array.isArray(patch)) return patch.map((value, i) => mergePayload(Array.isArray(base) ? base[i] : undefined, value));
    if (patch && typeof patch === 'object') {
        const out = base && typeof base === 'object' && !Array.isArray(base) ? { ...base } : {};
        for (const [key, value] of Object.entries(patch)) Object.defineProperty(out, key, { value: mergePayload(out[key], value), enumerable: true, writable: true, configurable: true });
        return out;
    }
    return patch;
}
export const LIVE_PATTERNS = [
    { id: 'raw-html', label: 'Raw HTML tag text', value: 'QA WAF test <html> <script>' },
    { id: 'escaped-html', label: 'Escaped HTML tag text', value: '<p>QA WAF test &lt;html&gt; &lt;script&gt;</p>' },
    { id: 'and-more', label: '& more', value: 'Partner & more details' }
];
export function buildLivePlan(endpoints, mode = 'endpoint') {
    if (!['endpoint', 'field'].includes(mode)) throw new Error('Choose quick endpoint mode or individual field mode.');
    const tasks = [], skipped = [], included = [];
    for (const endpoint of endpoints) {
        const reason = liveBatchSkip(endpoint);
        if (reason) { skipped.push({ path: endpoint.path, reason }); continue; }
        const fields = textFields([endpoint.body]);
        included.push({ path: endpoint.path, fields: fields.length, unknownTypes: endpoint.unknownTypes });
        tasks.push({ path: endpoint.path, body: JSON.stringify(endpoint.body), label: 'Plain sample baseline', fields: [], pattern: 'baseline' });
        if (!fields.length) continue;
        for (const group of mode === 'field' ? fields.map(field => [field]) : [fields]) for (const pattern of LIVE_PATTERNS) {
            tasks.push({ path: endpoint.path, body: JSON.stringify(mergePayload(endpoint.body, JSON.parse(bodyWith(group, pattern.value)))),
                label: `${pattern.label} · ${mode === 'field' ? group[0].selector : 'all discovered text fields together'}`,
                fields: group.map(field => field.selector), content: pattern.value, pattern: pattern.id });
        }
    }
    return { mode, tasks, included, skipped };
}
const block = text => {
    text = String(text ?? '');
    const fence = '`'.repeat(Math.max(3, ...[...text.matchAll(/`+/g)].map(m => m[0].length + 1)));
    return `${fence}\n${text}\n${fence}`;
};
export function liveHistoryMarkdown(rows, title = 'RiQS live STG report') {
    const lines = [`# ${title}`, '', 'Actual live HTTP results. 401 is login-required, not a successful save. Full payloads are omitted. Fields below identify where test content was supplied, not a gateway-confirmed rule match.', ''];
    for (const row of rows) {
        const result = row.result;
        lines.push(`## Request ${row.id}: ${result.status ?? 'Error'} · ${result.verdict}`, '', block(`${row.method} ${row.url}`), '',
            `Test: ${row.label}`, '', `Time: ${row.created_at}`, '',
            `HTTP: ${result.status ?? 'error'} · ${result.verdict}`, '',
            row.fields.length > 1 ? '**Fields were tested together; the gateway response does not identify which one caused the block.**' : '', '');
        if (!row.fields.length) lines.push('Baseline / manual request: no isolated test field was recorded.', '');
        for (const field of row.fields) {
            const values = reportFieldValues(row.body, field);
            if (!values.length && Object.hasOwn(row, 'content')) values.push({ field, value: row.content });
            if (!values.length) lines.push(`### Field: ${field}`, '', 'Exact value unavailable in the saved request shape.', '');
            for (const entry of values) lines.push(`### Field: ${entry.field}`, '', '**Exact content supplied**', '', reportCode(entry.value), '');
        }
        lines.push(`Gateway: ${result.server || '(Server header not supplied)'} · ${result.contentType || '(Content-Type not supplied)'}`, '', 'Live gateway rule ID: not available in this response; check gateway logs.', '');
    }
    return lines.join('\n');
}
