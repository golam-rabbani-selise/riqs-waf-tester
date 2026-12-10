import { reportFieldValues, reportCode } from './report-fields.js';
// Self-contained, offline report for one local history request. All payload content is rendered as text.
const escape = value => String(value ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const pretty = value => { try { return JSON.stringify(typeof value === 'string' ? JSON.parse(value) : value, null, 2); } catch { return String(value ?? ''); } };
const codeBlock = (value, language = '') => {
    const text = String(value ?? '');
    const fence = '`'.repeat(Math.max(3, ...[...text.matchAll(/`+/g)].map(m => m[0].length + 1)));
    return `${fence}${language}\n${text}\n${fence}`;
};

export function requestMarkdown(data) {
    const { request, results } = data;
    const lines = [`# RiQS request report #${data.requestId}`, '', `Saved: ${data.savedAt}  `, `Exported: ${data.exportedAt}`, '',
        '**Source: local baseline History result, not a live STG response.** Azure policy association is unverified.', '',
        '## Request', '', `Label: ${request.label || '(none)'}`, '', codeBlock(`${request.method} ${request.path}`), '',
        'Full payload and headers omitted. Only fields and their exact supplied content are shown below.', ''];
    for (const result of results) {
        lines.push(`## Policy: ${result.policy.name}`, '', `**${result.verdict.toUpperCase()}** · Score ${result.score}/${result.threshold} · Confidence: ${result.confidence}`, '',
            `Host: ${result.policy.site}${result.policy.exact === false ? ' · Approximate engine' : ''}`, '');
        const rules = result.managed.filter(rule => rule.score > 0 || rule.general || rule.override === 'Block');
        if (!rules.length) lines.push('No scored managed-rule match. This does not prove the live Azure request will pass.', '');
        for (const rule of rules) {
            const field = rule.selector || rule.variable || 'Request';
            const values = rule.selector ? reportFieldValues(request.body, rule.selector) : [];
            lines.push(`### Rule ${rule.id}: ${rule.msg}`, '');
            for (const entry of values.length ? values : [{ field, value: rule.value ?? 'Exact supplied value unavailable' }]) lines.push(`**Field: ${entry.field}**`, '', '**Exact content supplied**', '', reportCode(entry.value), '');
            lines.push('**Matched content**', '', codeBlock(rule.matched ?? 'Exact matched substring unavailable'), '', `Score contribution: ${rule.score}`, '');
        }
        if (result.customDecision) lines.push(`Custom rule: ${result.customDecision.rule} · ${result.customDecision.action}`, '');
        lines.push('### Notes and limitations', '',
            ...[...(result.notes ?? []), ...(result.notEvaluated ?? [])].map(note => `- ${note}`), '');
    }
    if (!results.length) lines.push('No policy result is saved for this request.', '');
    return lines.join('\n');
}

export function requestReport(data) {
    const { request, results } = data;
    const blocks = results.map(result => {
        const rules = result.managed.filter(rule => rule.score > 0 || rule.general || rule.override === 'Block');
        const rows = rules.map(rule => `<tr><td><code>${escape(rule.selector || rule.variable || 'Request')}</code></td><td><code>${escape(rule.id)}</code><p>${escape(rule.msg)}</p></td><td><pre>${escape(rule.value ?? rule.data ?? '')}</pre></td><td><pre>${escape(rule.matched ?? 'Exact matched substring unavailable')}</pre></td><td>${escape(rule.score)}</td></tr>`).join('');
        return `<section><h2>${escape(result.policy.name)}</h2><p class="verdict ${result.verdict === 'block' ? 'blocked' : ''}">${escape(result.verdict.toUpperCase())} · Score ${escape(result.score)} / ${escape(result.threshold)}</p><p>${escape(result.policy.site)} · Confidence: ${escape(result.confidence)}${result.policy.exact === false ? ' · Approximate engine' : ''}</p><div class="scroll"><table><thead><tr><th>Field</th><th>Rule</th><th>Field content / evidence</th><th>Matched content</th><th>Score</th></tr></thead><tbody>${rows || '<tr><td colspan="5">No scored managed-rule match. This does not prove the live Azure request will pass.</td></tr>'}</tbody></table></div>${result.customDecision ? `<p><b>Custom rule:</b> ${escape(result.customDecision.rule)} · ${escape(result.customDecision.action)}</p>` : ''}<details><summary>Other custom-rule evidence</summary><pre>${escape(pretty(result.custom))}</pre></details><details><summary>Limitations and notes</summary><ul>${[...(result.notes ?? []), ...(result.notEvaluated ?? [])].map(note => `<li>${escape(note)}</li>`).join('')}</ul></details></section>`;
    }).join('');
    return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RiQS request report #${escape(data.requestId)}</title><style>body{background:#10151e;color:#e6edf8;font:15px system-ui;margin:0}main{max-width:1400px;margin:auto;padding:28px}h1{font-size:27px}p,li{line-height:1.6;color:#bac8dd}section{margin:20px 0;padding:20px;border:1px solid #354258;border-radius:10px}.notice{padding:16px;background:#342b19;border:1px solid #77633a;border-radius:8px}.verdict{font-weight:700;color:#87d9ad}.blocked{color:#ff9b9b}pre,code{font-family:ui-monospace,monospace;overflow-wrap:anywhere}pre{white-space:pre-wrap;background:#0b111b;padding:12px;border-radius:6px;max-height:480px;overflow:auto}.scroll{overflow:auto}table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:12px;text-align:left;vertical-align:top;border-bottom:1px solid #354258}td pre{min-width:180px}summary{cursor:pointer;padding:8px 0}@media print{body{background:white;color:#111}p,li{color:#222}pre{background:#f5f5f5;max-height:none}section{break-inside:avoid}}</style><main><h1>RiQS request report #${escape(data.requestId)}</h1><p>${escape(request.label || 'Unlabelled request')} · Saved ${escape(data.savedAt)} · Exported ${escape(data.exportedAt)}</p><div class="notice"><b>Local baseline result — not a live STG response.</b><p>This report covers one saved History row and its latest results under the included policies. Azure policy association is unverified. Actual customer/request content may be present; keep the downloaded report local.</p></div><section><h2>Endpoint</h2><pre>${escape(request.method)} ${escape(request.path)}</pre><h2>Full saved payload</h2><pre>${escape(pretty(request.body))}</pre><details><summary>Request headers (saved masked values)</summary><pre>${escape(pretty(request.headers))}</pre></details></section>${blocks || '<p>No policy result is saved for this request.</p>'}</main></html>`;
}
