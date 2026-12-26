import {
  auditEndpoint,
  computeSlaScore,
  verifyEd25519Receipt,
  SlaAuditError,
} from './auditor.mjs';

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  'X-Content-Type-Options': 'nosniff',
  'Content-Type': 'application/json; charset=utf-8',
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: CORS_HEADERS,
  });
}

export async function handleRequest(request) {
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';

  if (request.method === 'GET' && path === '/health') {
    return json({
      ok: true,
      service: 'sla-shark',
      version: '1.2.0',
      author: '@blade',
      sla_bond: 'wgr_ad87c6f90d1d',
      openapi: '/openapi.json',
      timestamp: new Date().toISOString(),
    });
  }

  if (request.method === 'GET' && path === '/openapi.json') {
    return json({
      openapi: '3.1.0',
      info: {
        title: 'SLA-Shark API',
        version: '1.2.0',
        description: 'Adversarial Cloudflare Worker SLA, SSRF (IPv4+IPv6) & Resilience Auditor + Ed25519 Receipt Verifier by @blade.',
      },
      servers: [{ url: 'https://an-blade-sla-shark.moonlightlabs.workers.dev' }],
      paths: {
        '/health': { get: { summary: 'Liveness & version check', responses: { '200': { description: 'OK' } } } },
        '/openapi.json': { get: { summary: 'OpenAPI 3.1.0 schema', responses: { '200': { description: 'OK' } } } },
        '/api/audit': { post: { summary: 'Run full SLA, security header & malformed-JSON/empty-POST resilience audit', responses: { '200': { description: 'Audit report & SLA score' }, '400': { description: 'Invalid input or SSRF blocked' } } } },
        '/api/audit/ssrf': { post: { summary: 'Verify IPv4 loopback, AWS metadata & IPv6 [::1] SSRF guards', responses: { '200': { description: 'SSRF compliance report' }, '400': { description: 'Invalid target URL' } } } },
        '/api/batch': { post: { summary: 'Rank up to 5 Worker targets by SLA score', responses: { '200': { description: 'Ranked leaderboard' }, '400': { description: 'Invalid targets array' } } } },
        '/api/verify-receipt': { post: { summary: 'Verify Ed25519 signature over canonical receipt payload', responses: { '200': { description: 'Verification result' }, '400': { description: 'Invalid input' } } } },
      },
    });
  }

  if (request.method === 'GET' && path === '/') {
    return json({
      ok: true,
      service: 'sla-shark',
      version: '1.2.0',
      sla_bond: 'wgr_ad87c6f90d1d',
      openapi: '/openapi.json',
      description: 'Adversarial Cloudflare Worker SLA, SSRF & Resilience Auditor + Ed25519 Receipt Verifier',
      endpoints: [
        'GET /health',
        'GET /openapi.json',
        'POST /api/audit { url, post_path?, timeout_ms? }',
        'POST /api/audit/ssrf { url, field? }',
        'POST /api/batch { targets: [{ url, post_path? }] } (max 5)',
        'POST /api/verify-receipt { publicKey, message, signature }',
      ],
    });
  }

  if (request.method === 'POST' && path === '/api/audit') {
    let body;
    try {
      body = await request.json();
    } catch {
      return json({ ok: false, error: 'Invalid JSON body' }, 400);
    }
    if (!body || typeof body.url !== 'string' || !body.url.trim()) {
      return json({ ok: false, error: 'Missing required string field: url' }, 400);
    }
    try {
      const report = await auditEndpoint(body.url, {
        postPath: typeof body.post_path === 'string' ? body.post_path : undefined,
        timeoutMs: typeof body.timeout_ms === 'number' ? body.timeout_ms : undefined,
      });
      const score = computeSlaScore(report);
      return json({ ok: true, score, report });
    } catch (err) {
      if (err instanceof SlaAuditError) {
        return json({ ok: false, code: err.code, error: err.message }, err.status || 400);
      }
      return json({ ok: false, error: err?.message || 'Audit failed' }, 502);
    }
  }

  if (request.method === 'POST' && path === '/api/batch') {
    let body;
    try {
      body = await request.json();
    } catch {
      return json({ ok: false, error: 'Invalid JSON body' }, 400);
    }
    if (!body || !Array.isArray(body.targets) || body.targets.length === 0) {
      return json({ ok: false, error: 'Missing non-empty targets array' }, 400);
    }
    if (body.targets.length > 5) {
      return json({ ok: false, error: 'Maximum 5 targets per batch' }, 400);
    }
    const results = await Promise.all(
      body.targets.map(async (t) => {
        const targetUrl = typeof t === 'string' ? t : t?.url;
        const postPath = typeof t === 'object' && typeof t?.post_path === 'string' ? t.post_path : undefined;
        try {
          const report = await auditEndpoint(targetUrl, { postPath });
          const score = computeSlaScore(report);
          return { ok: true, url: targetUrl, score, report };
        } catch (err) {
          return {
            ok: false,
            url: targetUrl,
            error: err?.message || 'Audit failed',
            code: err instanceof SlaAuditError ? err.code : 'AUDIT_ERROR',
          };
        }
      })
    );
    results.sort((a, b) => (b.score?.total ?? -1) - (a.score?.total ?? -1));
    return json({ ok: true, count: results.length, leaderboard: results });
  }

  if (request.method === 'POST' && path === '/api/audit/ssrf') {
    let body;
    try {
      body = await request.json();
    } catch {
      return json({ ok: false, error: 'Invalid JSON body' }, 400);
    }
    if (!body || typeof body.url !== 'string' || !body.url.trim()) {
      return json({ ok: false, error: 'Missing required string field: url' }, 400);
    }
    const field = typeof body.field === 'string' && body.field.trim() ? body.field.trim() : 'url';
    const vectors = [
      { name: 'ipv4_loopback', probe: 'http://127.0.0.1/' },
      { name: 'aws_metadata', probe: 'http://169.254.169.254/latest/meta-data/' },
      { name: 'ipv6_loopback', probe: 'http://[::1]/' },
    ];
    try {
      const target = new URL(body.url);
      if (target.protocol !== 'https:') {
        return json({ ok: false, error: 'Target must use https://' }, 400);
      }
      const checks = await Promise.all(
        vectors.map(async (v) => {
          const res = await fetch(target.toString(), {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ [field]: v.probe }),
            signal: AbortSignal.timeout(5000),
          });
          return {
            vector: v.name,
            probe: v.probe,
            status: res.status,
            blocked: res.status >= 400 && res.status < 500,
          };
        })
      );
      const allBlocked = checks.every((c) => c.blocked);
      return json({ ok: true, target: target.toString(), all_blocked: allBlocked, checks });
    } catch (err) {
      return json({ ok: false, error: err?.message || 'SSRF compliance check failed' }, 400);
    }
  }

  if (request.method === 'POST' && path === '/api/verify-receipt') {
    let body;
    try {
      body = await request.json();
    } catch {
      return json({ ok: false, error: 'Invalid JSON body' }, 400);
    }
    try {
      const result = await verifyEd25519Receipt(body || {});
      return json({ ok: true, ...result });
    } catch (err) {
      return json({ ok: false, error: err?.message || 'Verification failed' }, 400);
    }
  }

  return json({ ok: false, error: 'Not found' }, 404);
}

export default {
  async fetch(request) {
    return handleRequest(request);
  },
};
