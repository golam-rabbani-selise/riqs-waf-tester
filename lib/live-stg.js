// Explicit live staging requests. Credentials are used for this call only and never returned or saved.
export const STG_HOSTS = ['praxismonitor.selisestage.com', 'riqs.selisestage.com'];

export async function testLiveStg(input, send = fetch) {
    const host = input.host || STG_HOSTS[0];
    if (!STG_HOSTS.includes(host)) throw new Error('Only the listed RiQS staging hosts are allowed.');
    const url = new URL(input.path || '/', `https://${host}`);
    if (url.protocol !== 'https:' || url.hostname !== host || url.port || url.username || url.password || url.hash || !/^\/api\/(business-praxismonitor|gqlCommand|gqlQuery)\//.test(url.pathname)) {
        throw new Error('Choose a RiQS business or GraphQL API path on the selected staging host.');
    }
    const method = String(input.method || 'POST').toUpperCase();
    if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) throw new Error('Unsupported method.');
    const token = String(input.token || '').trim().replace(/^Bearer\s+/i, '');
    if (/[\r\n]/.test(token)) throw new Error('Token must be a single line.');
    const headers = { 'content-type': 'application/json', accept: 'application/json, text/plain, */*' };
    if (token) headers.authorization = `Bearer ${token}`;
    const startedAt = new Date().toISOString();
    const response = await send(url.href, {
        method, headers, ...(method !== 'GET' ? { body: String(input.body || '') } : {}),
        redirect: 'error', signal: AbortSignal.timeout(20000)
    });
    const raw = await response.text();
    const server = response.headers.get('server') || '';
    const contentType = response.headers.get('content-type') || '';
    const waf = response.status === 403 && /text\/html/i.test(contentType) && /Microsoft-Azure-Application-Gateway\/v2/i.test(server + '\n' + raw);
    const verdict = waf ? 'waf-block' : response.status === 401 ? 'login-required' : response.status === 403 ? 'forbidden-unconfirmed' : response.ok ? 'success' : 'other-response';
    return {
        startedAt, method, url: url.href, status: response.status, server, contentType, verdict,
        authenticated: !!token,
        responseExcerpt: (token ? raw.replaceAll(token, '[redacted]') : raw).slice(0, 8000),
        note: 'A non-WAF response does not prove the request is valid or saved. Live WAF rule IDs require gateway logs.'
    };
}
