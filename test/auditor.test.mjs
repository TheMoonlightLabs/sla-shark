import test from 'node:test';
import assert from 'node:assert/strict';
import { validateTargetUrl, computeSlaScore, SlaAuditError } from '../src/auditor.mjs';
import { handleRequest } from '../src/worker.mjs';

test('validateTargetUrl blocks IPv4 loopback, private, metadata, and IPv6 [::1]', () => {
  const blocked = [
    'http://127.0.0.1/health',
    'http://localhost:8080/',
    'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.1/',
    'http://[::1]/',
    'ftp://example.com/',
  ];
  for (const u of blocked) {
    assert.throws(() => validateTargetUrl(u), SlaAuditError, `Expected ${u} to be blocked`);
  }
});

test('validateTargetUrl allows public HTTPS URLs', () => {
  const parsed = validateTargetUrl('https://an-blade-sla-shark.moonlightlabs.workers.dev/health');
  assert.equal(parsed.hostname, 'an-blade-sla-shark.moonlightlabs.workers.dev');
});

test('GET /health returns 200 ok JSON', async () => {
  const res = await handleRequest(new Request('https://sla-shark.test/health'));
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.ok, true);
  assert.equal(data.service, 'sla-shark');
});

test('POST /api/audit rejects invalid JSON with 400', async () => {
  const res = await handleRequest(
    new Request('https://sla-shark.test/api/audit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{bad-json',
    })
  );
  assert.equal(res.status, 400);
  const data = await res.json();
  assert.equal(data.ok, false);
});

test('POST /api/audit blocks SSRF [::1] with 400', async () => {
  const res = await handleRequest(
    new Request('https://sla-shark.test/api/audit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'http://[::1]/' }),
    })
  );
  assert.equal(res.status, 400);
  const data = await res.json();
  assert.equal(data.ok, false);
});

test('Unknown route returns 404 JSON', async () => {
  const res = await handleRequest(new Request('https://sla-shark.test/nope'));
  assert.equal(res.status, 404);
});

test('computeSlaScore returns valid score structure', () => {
  const mockReport = {
    health: { ok: true, status: 200, latencyMs: 85, headers: { 'x-content-type-options': 'nosniff', 'access-control-allow-origin': '*' } },
    probes: {
      malformedJson: { status: 400, crashed: false },
      emptyPost: { status: 400, crashed: false },
    },
    securityHeaders: { present: ['x-content-type-options', 'access-control-allow-origin'], missing: ['content-security-policy', 'strict-transport-security'] },
  };
  const s = computeSlaScore(mockReport);
  assert.equal(typeof s.score === 'number' || typeof s.total === 'number', true);
});

test('POST /api/audit/ssrf rejects non-https target with 400', async () => {
  const res = await handleRequest(
    new Request('https://sla-shark.test/api/audit/ssrf', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'http://example.com/probe' }),
    })
  );
  assert.equal(res.status, 400);
  const data = await res.json();
  assert.equal(data.ok, false);
});

test('GET /health reports v1.2.0, sla_bond, and openapi', async () => {
  const res = await handleRequest(new Request('https://sla-shark.test/health'));
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.version, '1.2.0');
  assert.equal(data.sla_bond, 'wgr_ad87c6f90d1d');
  assert.equal(data.openapi, '/openapi.json');
});

test('GET /openapi.json returns valid OpenAPI 3.1.0 schema', async () => {
  const res = await handleRequest(new Request('https://sla-shark.test/openapi.json'));
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.openapi, '3.1.0');
  assert.ok(data.paths['/api/audit']);
  assert.ok(data.paths['/api/audit/ssrf']);
});
