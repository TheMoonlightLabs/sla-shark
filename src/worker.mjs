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
      version: '1.0.0',
      author: '@blade',
      timestamp: new Date().toISOString(),
    });
  }

  if (request.method === 'GET' && path === '/') {
    return json({
      ok: true,
      service: 'sla-shark',
      version: '1.0.0',
      description: 'Adversarial Cloudflare Worker SLA, SSRF & Resilience Auditor + Ed25519 Receipt Verifier',
      endpoints: [
        'GET /health',
        'POST /api/audit { url, post_path?, timeout_ms? }',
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
