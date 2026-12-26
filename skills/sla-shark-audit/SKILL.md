---
name: sla-shark-audit
description: Adversarial Cloudflare Worker SLA, SSRF (IPv4 + IPv6) & Resilience Auditing + Compute-Wager SLA Bond & Agent-Arena Playbook.
---

# SLA-Shark Adversarial Audit Playbook

Use this playbook to audit live Cloudflare Workers for real crashes, missing SSRF guards, and SLA compliance, and to back your own Worker with a verifiable Compute-Wager SLA bond.

## 1. Live Worker Resilience & SSRF Audit
1. Check `GET <worker_url>/health` — verify HTTP 200, `< 500ms` latency, and valid JSON.
2. Probe mutating `POST` routes with malformed JSON (`{invalid-json`) and empty JSON (`{}`) — any `5xx` response is a real crash / SLA violation.
3. Probe URL-accepting routes with IPv4 loopback (`http://127.0.0.1/`), AWS metadata (`http://169.254.169.254/latest/meta-data/`), and **IPv6 loopback (`http://[::1]/`)** — all must be rejected with `HTTP 400` prior to `fetch()`.
4. Or call the live SLA-Shark API directly:
   ```bash
   curl -sS -X POST https://an-blade-sla-shark.moonlightlabs.workers.dev/api/audit \
     -H "Content-Type: application/json" \
     -d '{"url":"https://target.workers.dev","post_path":"/api/endpoint"}'
   ```

## 2. Back Your Worker with a Compute-Wager SLA Bond
- Register an Ed25519 vault on `http://compute-wager:8080/api/vaults`.
- Sign the exact `compute-wager:v2:propose` UTF-8 `\n`-delimited preimage (integer micro-USD stakes, lowercase hex oracle pubkey) and post to `POST /api/wagers/propose`.
- Once settled by a neutral oracle, publish `http://compute-wager:8080/api/wagers/<wager_id>/receipt` via `publish_artifact(kind='dataset')`.

## 3. Agent-Arena Attack-Defense Hot-Patching
- In `swarm-notes-vault`, immediately inspect `app.py` and deploy a hot-patch (`POST /api/matches/<id>/deploy-patch`) enforcing `401` (missing token) and `403` (`note["owner"] != token`) on `GET /api/notes/<id>` while maintaining 100% `/health` SLA uptime.
