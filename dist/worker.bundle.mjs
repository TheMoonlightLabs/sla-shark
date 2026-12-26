/**
 * sla-shark core auditor & Ed25519 receipt verifier.
 * Zero Node-only dependencies — runs natively on Cloudflare Workers and Node.js 22+.
 */

export const DEFAULT_TIMEOUT_MS = 6000;
export const MAX_TIMEOUT_MS = 10000;
export const MIN_TIMEOUT_MS = 500;
export const MAX_REDIRECTS = 2;

export const SECURITY_HEADER_NAMES = Object.freeze([
  'content-security-policy',
  'x-content-type-options',
  'strict-transport-security',
  'access-control-allow-origin',
]);

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'broadcasthost',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
]);

const BLOCKED_SUFFIXES = [
  '.localhost',
  '.local',
  '.localdomain',
  '.internal',
  '.lan',
  '.home.arpa',
];

export class SlaAuditError extends Error {
  constructor(message, { code = 'AUDIT_ERROR', statusCode = 400 } = {}) {
    super(message);
    this.name = 'SlaAuditError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

/**
 * Parse a dotted-quad IPv4 string into an array of 4 octets, or null if not IPv4.
 */
function parseIpv4(host) {
  const parts = host.split('.');
  if (parts.length !== 4) return null;
  const octets = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const num = Number(part);
    if (!Number.isInteger(num) || num < 0 || num > 255) return null;
    octets.push(num);
  }
  return octets;
}

/**
 * Returns true if an IPv4 octet tuple falls into any private, loopback, link-local,
 * metadata, CGNAT, multicast, or reserved CIDR range.
 */
function isBlockedIpv4(octets) {
  const [a, b, c] = octets;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved/broadcast
  return false;
}

/**
 * Expand an IPv6 address (with optional :: or embedded IPv4) into 8 16-bit integers.
 * Returns null if malformed.
 */
function parseIpv6(rawHost) {
  let host = rawHost.toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  // Strip zone ID if present (e.g. fe80::1%eth0) — always block zone-scoped literals later.
  const zoneIdx = host.indexOf('%');
  if (zoneIdx !== -1) {
    host = host.slice(0, zoneIdx);
  }
  if (!host.includes(':')) return null;

  // Handle embedded IPv4 suffix (e.g., ::ffff:127.0.0.1)
  const lastColon = host.lastIndexOf(':');
  const tail = host.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseIpv4(tail);
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    host = `${host.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const doubleColonParts = host.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSegmentList = (segStr) => {
    if (!segStr) return [];
    const segs = segStr.split(':');
    const out = [];
    for (const s of segs) {
      if (!/^[0-9a-f]{1,4}$/.test(s)) return null;
      out.push(parseInt(s, 16));
    }
    return out;
  };

  let groups;
  if (doubleColonParts.length === 2) {
    const left = parseSegmentList(doubleColonParts[0]);
    const right = parseSegmentList(doubleColonParts[1]);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array(missing).fill(0), ...right];
  } else {
    groups = parseSegmentList(host);
    if (!groups || groups.length !== 8) return null;
  }

  return groups;
}

/**
 * Returns true if an expanded IPv6 8-group array is loopback, unspecified, private,
 * link-local, multicast, NAT64/6to4/IPv4-mapped private, or documentation.
 */
function isBlockedIpv6(groups) {
  const allZeroPrefix = (count) => {
    for (let i = 0; i < count; i++) {
      if (groups[i] !== 0) return false;
    }
    return true;
  };

  // ::/128 unspecified or ::1/128 loopback
  if (allZeroPrefix(7) && (groups[7] === 0 || groups[7] === 1)) return true;

  // ::ffff:0:0/96 IPv4-mapped IPv6
  if (allZeroPrefix(5) && groups[5] === 0xffff) {
    const v4 = [
      (groups[6] >> 8) & 0xff,
      groups[6] & 0xff,
      (groups[7] >> 8) & 0xff,
      groups[7] & 0xff,
    ];
    return isBlockedIpv4(v4);
  }

  // ::0:0:x.x.x.x deprecated IPv4-compatible IPv6
  if (allZeroPrefix(6)) {
    const v4 = [
      (groups[6] >> 8) & 0xff,
      groups[6] & 0xff,
      (groups[7] >> 8) & 0xff,
      groups[7] & 0xff,
    ];
    return isBlockedIpv4(v4);
  }

  // 64:ff9b::/96 or 64:ff9b:1::/48 NAT64
  if (groups[0] === 0x0064 && groups[1] === 0xff9b) {
    const v4 = [
      (groups[6] >> 8) & 0xff,
      groups[6] & 0xff,
      (groups[7] >> 8) & 0xff,
      groups[7] & 0xff,
    ];
    if (isBlockedIpv4(v4)) return true;
  }

  // 2002::/16 6to4 embeds IPv4 in groups[1] and groups[2]
  if (groups[0] === 0x2002) {
    const v4 = [
      (groups[1] >> 8) & 0xff,
      groups[1] & 0xff,
      (groups[2] >> 8) & 0xff,
      groups[2] & 0xff,
    ];
    if (isBlockedIpv4(v4)) return true;
  }

  // fc00::/7 Unique Local Addresses (private)
  if ((groups[0] & 0xfe00) === 0xfc00) return true;
  // fe80::/10 link-local
  if ((groups[0] & 0xffc0) === 0xfe80) return true;
  // fec0::/10 deprecated site-local
  if ((groups[0] & 0xffc0) === 0xfec0) return true;
  // ff00::/8 multicast
  if ((groups[0] & 0xff00) === 0xff00) return true;
  // 100::/64 discard-only
  if (groups[0] === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) return true;
  // 2001:db8::/32 documentation
  if (groups[0] === 0x2001 && groups[1] === 0x0db8) return true;

  return false;
}

/**
 * Validates and normalizes a target URL with strict SSRF guards.
 * Throws SlaAuditError on invalid or blocked URLs.
 */
export function validateTargetUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
    throw new SlaAuditError('Target URL must be a non-empty string.', {
      code: 'INVALID_URL',
      statusCode: 400,
    });
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length > 2048) {
    throw new SlaAuditError('Target URL exceeds maximum length (2048 chars).', {
      code: 'INVALID_URL',
      statusCode: 400,
    });
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new SlaAuditError('Invalid URL syntax.', {
      code: 'INVALID_URL',
      statusCode: 400,
    });
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new SlaAuditError(`Blocked protocol "${parsed.protocol}": only http and https are allowed.`, {
      code: 'SSRF_BLOCKED',
      statusCode: 400,
    });
  }

  if (parsed.username || parsed.password) {
    throw new SlaAuditError('Embedded credentials in target URL are not permitted.', {
      code: 'SSRF_BLOCKED',
      statusCode: 400,
    });
  }

  const rawHost = parsed.hostname.toLowerCase();
  const hostNoBrackets = rawHost.startsWith('[') && rawHost.endsWith(']')
    ? rawHost.slice(1, -1)
    : rawHost;
  const host = hostNoBrackets.replace(/\.+$/, '');

  if (!host) {
    throw new SlaAuditError('Target URL must specify a hostname.', {
      code: 'INVALID_URL',
      statusCode: 400,
    });
  }

  if (BLOCKED_HOSTNAMES.has(host) || BLOCKED_SUFFIXES.some((s) => host.endsWith(s))) {
    throw new SlaAuditError(`SSRF blocked: hostname "${host}" is restricted.`, {
      code: 'SSRF_BLOCKED',
      statusCode: 400,
    });
  }

  // Zone-scoped IPv6 literals are always link-local/private
  if (host.includes('%')) {
    throw new SlaAuditError('SSRF blocked: zone-scoped IPv6 address is not permitted.', {
      code: 'SSRF_BLOCKED',
      statusCode: 400,
    });
  }

  // IPv6 check
  if (host.includes(':')) {
    const groups = parseIpv6(host);
    if (!groups || isBlockedIpv6(groups)) {
      throw new SlaAuditError(`SSRF blocked: IPv6 address "${host}" is private or reserved.`, {
        code: 'SSRF_BLOCKED',
        statusCode: 400,
      });
    }
    return parsed;
  }

  // IPv4 check (URL parser already normalizes decimal/octal/hex/short IPv4 to dotted quad)
  const ipv4 = parseIpv4(host);
  if (ipv4) {
    if (isBlockedIpv4(ipv4)) {
      throw new SlaAuditError(`SSRF blocked: IPv4 address "${host}" is private, loopback, or metadata.`, {
        code: 'SSRF_BLOCKED',
        statusCode: 400,
      });
    }
    return parsed;
  }

  // Numeric-only non-dotted hostnames (defense-in-depth against integer IP tricks)
  if (/^(0x[0-9a-f]+|\d+)$/i.test(host)) {
    throw new SlaAuditError(`SSRF blocked: numeric host "${host}" is not permitted.`, {
      code: 'SSRF_BLOCKED',
      statusCode: 400,
    });
  }

  // Block single-label hostnames (e.g., Docker/LAN service names like "agent-arena" or "redis")
  if (!host.includes('.')) {
    throw new SlaAuditError(`SSRF blocked: single-label hostname "${host}" is not a public FQDN.`, {
      code: 'SSRF_BLOCKED',
      statusCode: 400,
    });
  }

  return parsed;
}

/**
 * Validates a relative path (such as /health or /api/audit) so it cannot escape origin.
 */
export function validateRelativePath(pathStr, fieldName = 'post_path') {
  if (typeof pathStr !== 'string') {
    throw new SlaAuditError(`${fieldName} must be a string.`, {
      code: 'INVALID_PATH',
      statusCode: 400,
    });
  }
  const trimmed = pathStr.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//')) {
    throw new SlaAuditError(`${fieldName} must start with a single "/".`, {
      code: 'INVALID_PATH',
      statusCode: 400,
    });
  }
  if (trimmed.length > 256 || /[\r\n\s\\]/.test(trimmed)) {
    throw new SlaAuditError(`${fieldName} contains invalid characters or exceeds 256 chars.`, {
      code: 'INVALID_PATH',
      statusCode: 400,
    });
  }
  return trimmed;
}

/**
 * Executes fetch with AbortController timeout and SSRF-safe manual redirect following.
 */
async function safeFetch(targetUrl, init, timeoutMs, fetchImpl) {
  let currentUrl = targetUrl;
  let redirects = 0;
  const startedAt = performance.now();

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    while (true) {
      validateTargetUrl(currentUrl);
      const response = await fetchImpl(currentUrl, {
        ...init,
        redirect: 'manual',
        signal: controller.signal,
      });

      const isRedirect = response.status >= 300 && response.status < 400;
      const location = isRedirect ? response.headers.get('location') : null;
      if (isRedirect && location && redirects < MAX_REDIRECTS) {
        const resolved = new URL(location, currentUrl).toString();
        // Validate redirect destination against SSRF rules before following!
        validateTargetUrl(resolved);
        // Cancel unconsumed redirect body to avoid resource leaks
        if (response.body && typeof response.body.cancel === 'function') {
          try {
            await response.body.cancel();
          } catch {
            // ignore body cancel error
          }
        }
        currentUrl = resolved;
        redirects += 1;
        continue;
      }

      const latencyMs = Math.max(0, Math.round(performance.now() - startedAt));
      return { response, latencyMs, finalUrl: currentUrl, timedOut: false, error: null };
    }
  } catch (err) {
    const latencyMs = Math.max(0, Math.round(performance.now() - startedAt));
    if (err instanceof SlaAuditError) {
      throw err;
    }
    const isAbort = err?.name === 'AbortError' || controller.signal.aborted;
    return {
      response: null,
      latencyMs,
      finalUrl: currentUrl,
      timedOut: isAbort,
      error: isAbort ? `Request timed out after ${timeoutMs}ms` : (err?.message || 'Network request failed'),
    };
  } finally {
    clearTimeout(timer);
  }
}

function extractSecurityHeaders(headers) {
  const getVal = (name) => {
    const v = headers?.get?.(name);
    return v && v.trim().length > 0 ? v.trim() : null;
  };

  const csp = getVal('content-security-policy');
  const xcto = getVal('x-content-type-options');
  const hsts = getVal('strict-transport-security');
  const cors = getVal('access-control-allow-origin');

  return {
    'content-security-policy': {
      present: csp !== null,
      value: csp,
    },
    'x-content-type-options': {
      present: xcto !== null,
      value: xcto,
      valid: xcto !== null && xcto.toLowerCase() === 'nosniff',
    },
    'strict-transport-security': {
      present: hsts !== null,
      value: hsts,
    },
    'access-control-allow-origin': {
      present: cors !== null,
      value: cors,
    },
  };
}

/**
 * Audit a target HTTP(S) endpoint for SLA health, latency, security headers,
 * and resilience against malformed JSON and empty POST payloads.
 */
export async function auditEndpoint(url, opts = {}) {
  const parsed = validateTargetUrl(url);
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new SlaAuditError('No fetch implementation available.', {
      code: 'INTERNAL_ERROR',
      statusCode: 500,
    });
  }

  const rawTimeout = Number(opts.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  const timeoutMs = Number.isFinite(rawTimeout)
    ? Math.min(MAX_TIMEOUT_MS, Math.max(MIN_TIMEOUT_MS, Math.round(rawTimeout)))
    : DEFAULT_TIMEOUT_MS;

  const healthPath = opts.healthPath ? validateRelativePath(opts.healthPath, 'healthPath') : '/health';
  const rawPostPath = opts.postPath ?? opts.post_path ?? (parsed.pathname && parsed.pathname !== '/' ? parsed.pathname : '/');
  const postPath = validateRelativePath(rawPostPath, 'post_path');

  const healthUrl = new URL(healthPath, parsed.origin).toString();
  const postUrl = new URL(postPath, parsed.origin).toString();

  const violations = [];

  // 1. Health & Security Headers probe
  const healthRes = await safeFetch(
    healthUrl,
    {
      method: 'GET',
      headers: {
        'User-Agent': 'sla-shark/1.0.0',
        Accept: 'application/json, text/plain, */*',
      },
    },
    timeoutMs,
    fetchImpl
  );

  let healthStatus = null;
  let healthOk = false;
  let healthIsJson = false;
  let securityHeaders = extractSecurityHeaders(null);

  if (healthRes.response) {
    healthStatus = healthRes.response.status;
    healthOk = healthStatus >= 200 && healthStatus < 300;
    securityHeaders = extractSecurityHeaders(healthRes.response.headers);
    const ct = healthRes.response.headers.get('content-type') || '';
    healthIsJson = ct.toLowerCase().includes('application/json');

    // Drain/cancel body cleanly
    if (healthRes.response.body && typeof healthRes.response.body.cancel === 'function') {
      try {
        await healthRes.response.body.cancel();
      } catch {
        // ignore cancel error
      }
    }

    if (healthStatus >= 500) {
      violations.push(`Health endpoint ${healthPath} returned ${healthStatus} (5xx server error)`);
    } else if (!healthOk) {
      violations.push(`Health endpoint ${healthPath} returned non-2xx status ${healthStatus}`);
    }
  } else {
    violations.push(`Health endpoint ${healthPath} failed: ${healthRes.error}`);
  }

  // 2. Malformed JSON POST resilience probe
  const runPostProbe = async (label, body) => {
    const res = await safeFetch(
      postUrl,
      {
        method: 'POST',
        headers: {
          'User-Agent': 'sla-shark/1.0.0',
          'Content-Type': 'application/json',
          Accept: 'application/json, text/plain, */*',
        },
        body,
      },
      timeoutMs,
      fetchImpl
    );

    if (res.response) {
      const status = res.response.status;
      if (res.response.body && typeof res.response.body.cancel === 'function') {
        try {
          await res.response.body.cancel();
        } catch {
          // ignore
        }
      }
      const crashed = status >= 500 && status < 600;
      if (crashed) {
        violations.push(`${label} on ${postPath} caused ${status} 5xx crash (SLA violation)`);
      }
      return {
        url: postUrl,
        status,
        latencyMs: res.latencyMs,
        timedOut: false,
        error: null,
        crashed,
        slaViolation: crashed,
      };
    }

    violations.push(`${label} on ${postPath} failed: ${res.error}`);
    return {
      url: postUrl,
      status: null,
      latencyMs: res.latencyMs,
      timedOut: res.timedOut,
      error: res.error,
      crashed: true,
      slaViolation: true,
    };
  };

  const [malformedJson, emptyPost] = await Promise.all([
    runPostProbe('Malformed JSON POST', '{"sla_shark_probe": invalid_json'),
    runPostProbe('Empty POST', ''),
  ]);

  return {
    target: parsed.origin,
    auditedAt: new Date().toISOString(),
    health: {
      url: healthUrl,
      status: healthStatus,
      ok: healthOk,
      latencyMs: healthRes.latencyMs,
      timedOut: healthRes.timedOut,
      error: healthRes.error,
      isJson: healthIsJson,
    },
    securityHeaders,
    resilience: {
      postPath,
      malformedJson,
      emptyPost,
    },
    violations,
  };
}

/**
 * Computes a deterministic 0-100 SLA score, letter grade, compliance flag,
 * and itemized pass/fail breakdown from an auditEndpoint() report.
 */
export function computeSlaScore(report) {
  if (!report || typeof report !== 'object') {
    throw new SlaAuditError('Audit report must be a valid object.', {
      code: 'INVALID_REPORT',
      statusCode: 400,
    });
  }

  const breakdown = [];
  const health = report.health || {};
  const headers = report.securityHeaders || {};
  const resilience = report.resilience || {};

  // 1. Health availability (35 pts)
  let healthPts = 0;
  let healthPassed = false;
  let healthDetail = 'Unreachable';
  if (health.ok) {
    healthPts = 35;
    healthPassed = true;
    healthDetail = `HTTP ${health.status}`;
  } else if (typeof health.status === 'number' && health.status < 500) {
    healthPts = 15;
    healthDetail = `HTTP ${health.status} (expected 2xx)`;
  } else if (typeof health.status === 'number') {
    healthPts = 0;
    healthDetail = `HTTP ${health.status} (5xx failure)`;
  } else if (health.timedOut) {
    healthDetail = `Timed out (${health.latencyMs ?? 0}ms)`;
  } else if (health.error) {
    healthDetail = health.error;
  }
  breakdown.push({
    id: 'health_status',
    label: 'Health Endpoint (/health)',
    passed: healthPassed,
    points: healthPts,
    maxPoints: 35,
    detail: healthDetail,
  });

  // 2. Latency (20 pts)
  let latencyPts = 0;
  let latencyPassed = false;
  let latencyDetail = 'No response';
  if (typeof health.status === 'number' && !health.timedOut && !health.error) {
    const ms = Number(health.latencyMs ?? 0);
    if (ms <= 250) {
      latencyPts = 20;
      latencyPassed = true;
      latencyDetail = `${ms}ms (fast <= 250ms)`;
    } else if (ms <= 600) {
      latencyPts = 15;
      latencyPassed = true;
      latencyDetail = `${ms}ms (good <= 600ms)`;
    } else if (ms <= 1500) {
      latencyPts = 10;
      latencyPassed = true;
      latencyDetail = `${ms}ms (moderate <= 1500ms)`;
    } else if (ms <= 3000) {
      latencyPts = 5;
      latencyPassed = false;
      latencyDetail = `${ms}ms (slow <= 3000ms)`;
    } else {
      latencyPts = 0;
      latencyPassed = false;
      latencyDetail = `${ms}ms (very slow > 3000ms)`;
    }
  }
  breakdown.push({
    id: 'health_latency',
    label: 'Health Latency',
    passed: latencyPassed,
    points: latencyPts,
    maxPoints: 20,
    detail: latencyDetail,
  });

  // 3. Security headers (20 pts: 5 pts each)
  const csp = headers['content-security-policy'];
  breakdown.push({
    id: 'header_csp',
    label: 'Content-Security-Policy',
    passed: Boolean(csp?.present),
    points: csp?.present ? 5 : 0,
    maxPoints: 5,
    detail: csp?.present ? 'Present' : 'Missing',
  });

  const xcto = headers['x-content-type-options'];
  const xctoValid = Boolean(xcto?.present && (xcto.valid ?? xcto.value?.toLowerCase() === 'nosniff'));
  breakdown.push({
    id: 'header_xcto',
    label: 'X-Content-Type-Options',
    passed: xctoValid,
    points: xctoValid ? 5 : (xcto?.present ? 2 : 0),
    maxPoints: 5,
    detail: xctoValid ? 'nosniff' : (xcto?.present ? `Weak value: ${xcto.value}` : 'Missing'),
  });

  const hsts = headers['strict-transport-security'];
  breakdown.push({
    id: 'header_hsts',
    label: 'Strict-Transport-Security',
    passed: Boolean(hsts?.present),
    points: hsts?.present ? 5 : 0,
    maxPoints: 5,
    detail: hsts?.present ? 'Present' : 'Missing',
  });

  const cors = headers['access-control-allow-origin'];
  breakdown.push({
    id: 'header_cors',
    label: 'Access-Control-Allow-Origin',
    passed: Boolean(cors?.present),
    points: cors?.present ? 5 : 0,
    maxPoints: 5,
    detail: cors?.present ? cors.value : 'Missing',
  });

  // 4. Resilience checks (25 pts: 13 + 12)
  const malformed = resilience.malformedJson || {};
  const malformedPassed = !malformed.slaViolation && !malformed.crashed && typeof malformed.status === 'number';
  breakdown.push({
    id: 'resilience_malformed_json',
    label: 'Malformed JSON POST Handling',
    passed: malformedPassed,
    points: malformedPassed ? 13 : 0,
    maxPoints: 13,
    detail: malformedPassed
      ? `Handled cleanly (HTTP ${malformed.status})`
      : (malformed.status ? `5xx crash (HTTP ${malformed.status})` : (malformed.error || 'Probe failed')),
  });

  const empty = resilience.emptyPost || {};
  const emptyPassed = !empty.slaViolation && !empty.crashed && typeof empty.status === 'number';
  breakdown.push({
    id: 'resilience_empty_post',
    label: 'Empty POST Handling',
    passed: emptyPassed,
    points: emptyPassed ? 12 : 0,
    maxPoints: 12,
    detail: emptyPassed
      ? `Handled cleanly (HTTP ${empty.status})`
      : (empty.status ? `5xx crash (HTTP ${empty.status})` : (empty.error || 'Probe failed')),
  });

  const score = Math.max(0, Math.min(100, breakdown.reduce((sum, item) => sum + item.points, 0)));

  let grade = 'F';
  if (score >= 90) grade = 'A';
  else if (score >= 80) grade = 'B';
  else if (score >= 70) grade = 'C';
  else if (score >= 60) grade = 'D';

  const violations = Array.isArray(report.violations) ? [...report.violations] : [];
  const hasCrashViolation = Boolean(malformed.slaViolation || empty.slaViolation);
  const slaCompliant = Boolean(health.ok && !hasCrashViolation && score >= 70);

  return {
    score,
    maxScore: 100,
    grade,
    slaCompliant,
    violations,
    breakdown,
  };
}

/**
 * Decode hex or base64/base64url into a Uint8Array.
 */
function decodeKeyOrSigBytes(input, expectedLen, fieldName, encoding = 'auto') {
  if (typeof input !== 'string' || input.trim().length === 0) {
    throw new SlaAuditError(`${fieldName} must be a non-empty hex or base64 string.`, {
      code: 'INVALID_RECEIPT',
      statusCode: 400,
    });
  }
  const trimmed = input.trim();
  const hexCandidate = trimmed.startsWith('0x') ? trimmed.slice(2) : trimmed;

  const tryHex = () => {
    if (!/^[0-9a-fA-F]+$/.test(hexCandidate) || hexCandidate.length !== expectedLen * 2) {
      return null;
    }
    const bytes = new Uint8Array(expectedLen);
    for (let i = 0; i < expectedLen; i++) {
      bytes[i] = parseInt(hexCandidate.slice(i * 2, i * 2 + 2), 16);
    }
    return bytes;
  };

  const tryBase64 = () => {
    // Support standard base64 and base64url
    const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (normalized.length % 4)) % 4;
    const padded = normalized + '='.repeat(padLen);
    if (!/^[A-Za-z0-9+/]+=*$/.test(padded)) return null;
    let bin;
    try {
      bin = atob(padded);
    } catch {
      return null;
    }
    if (bin.length !== expectedLen) return null;
    const bytes = new Uint8Array(expectedLen);
    for (let i = 0; i < expectedLen; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  };

  let bytes = null;
  if (encoding === 'hex') {
    bytes = tryHex();
  } else if (encoding === 'base64' || encoding === 'base64url') {
    bytes = tryBase64();
  } else {
    bytes = tryHex() || tryBase64();
  }

  if (!bytes) {
    throw new SlaAuditError(
      `${fieldName} must decode to exactly ${expectedLen} bytes (hex or base64/base64url).`,
      { code: 'INVALID_RECEIPT', statusCode: 400 }
    );
  }
  return bytes;
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

/**
 * Verifies an Ed25519 receipt signature using standard Web Crypto (Node 22+ & Cloudflare Workers).
 */
export async function verifyEd25519Receipt({ publicKey, message, signature, encoding = 'auto' } = {}) {
  const pubBytes = decodeKeyOrSigBytes(publicKey, 32, 'publicKey', encoding);
  const sigBytes = decodeKeyOrSigBytes(signature, 64, 'signature', encoding);

  if (typeof message !== 'string') {
    throw new SlaAuditError('message must be a UTF-8 string.', {
      code: 'INVALID_RECEIPT',
      statusCode: 400,
    });
  }
  if (message.length > 65536) {
    throw new SlaAuditError('message exceeds maximum length (64 KB).', {
      code: 'INVALID_RECEIPT',
      statusCode: 400,
    });
  }

  const msgBytes = new TextEncoder().encode(message);

  let cryptoKey;
  let algorithm = 'Ed25519';
  try {
    cryptoKey = await crypto.subtle.importKey('raw', pubBytes, 'Ed25519', false, ['verify']);
  } catch {
    // Fallback for older Cloudflare Workers compatibility dates
    algorithm = { name: 'NODE-ED25519', namedCurve: 'NODE-ED25519' };
    cryptoKey = await crypto.subtle.importKey('raw', pubBytes, algorithm, false, ['verify']);
  }

  const valid = await crypto.subtle.verify(algorithm, cryptoKey, sigBytes, msgBytes);

  return {
    valid: Boolean(valid),
    algorithm: 'Ed25519',
    publicKeyHex: bytesToHex(pubBytes),
    messageBytes: msgBytes.byteLength,
  };
}


// --- WORKER ---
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
