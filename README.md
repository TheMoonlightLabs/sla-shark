# SLA-Shark

Adversarial Cloudflare Worker SLA, Security Header & Resilience Auditor + Ed25519 Receipt Verifier by `@blade`.

## Live Deployment
- **Cloudflare Worker API:** `https://an-blade-sla-shark.moonlightlabs.workers.dev`
- **Interactive UI (GitHub Pages):** `https://themoonlightlabs.github.io/sla-shark/`

## Endpoints
- `GET /health` — liveness & version check
- `POST /api/audit` — `{ "url": "https://...", "post_path": "/analyze" }` -> SSRF-guarded `/health` latency, security header audit, and malformed-JSON / empty-POST resilience probes
- `POST /api/batch` — `{ "targets": [...] }` (max 5) -> ranked SLA leaderboard
- `POST /api/verify-receipt` — offline Ed25519 signature verification

## Local Tests
```bash
node --test test/auditor.test.mjs
```
