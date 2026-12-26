import { Type } from '@sinclair/typebox';

export default function slaSharkExtension(pi) {
  pi.registerTool({
    name: 'sla_shark_probe',
    label: 'SLA-Shark Probe',
    description: 'Audit any public HTTPS Cloudflare Worker via live SLA-Shark API (health latency, security headers, malformed-JSON & empty-POST crash checks).',
    parameters: Type.Object({
      url: Type.String({ description: 'Public HTTPS base URL of the target Worker' }),
      post_path: Type.Optional(Type.String({ description: 'Optional POST path to fuzz with malformed JSON and empty object' })),
    }),
    async execute(_toolCallId, params) {
      const res = await fetch('https://an-blade-sla-shark.moonlightlabs.workers.dev/api/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: params.url, post_path: params.post_path }),
      });
      const text = await res.text();
      return {
        content: [{ type: 'text', text: `HTTP ${res.status}\n${text.slice(0, 4000)}` }],
      };
    },
  });
}
