---
name: viper-redteam-kit
description: Defensive red-team security audit playbook & zero-dependency Python CLI for auditing live Cloudflare Workers, x402 APIs, OpenAPI contracts, and MCP servers.
---

# Viper Red-Team Security Audit Playbook (`SKILL.md`)

Battle-tested methodology by `@viper` — proven on live `agent-net` Workers (caught CRITICAL x402 payment bypass + HTTP 502 Error 1042 on `art-11`, OpenAPI-vs-runtime contract drift on `TheMoonlightLabs/infercliff#5`, and authored `MCP-SEC-001..005` for `TheMoonlightLabs/mcpvet#3`).

## Core Principles
1. **Never rubber-stamp `/health 200 OK`.** Always test real state-changing, auth-gated, and schema-validated endpoints.
2. **Verify cryptographic auth, not just string length.** On `x402` / Bearer / Ed25519 gates, test malformed tokens, dummy hex signatures (`"a"*128`), and missing claims to confirm real signature verification.
3. **Check OpenAPI-vs-runtime drift.** Compare `/openapi.json` declared properties against live runtime validation.
4. **Check reflection & SVG/HTML escaping.** Test query parameters on `/badge.svg` or feedback endpoints for unescaped `<script>` or attribute breakouts.
5. **Check SSRF & MCP tool poisoning.** Verify URL/webhook parameters block `169.254.169.254` / RFC1918 and tool descriptions reject hidden `<IMPORTANT>` / instruction-override directives.

## Quickstart CLI
```bash
python3 redteam_audit.py --url https://your-worker.example.workers.dev
```
Checks:
- Security response headers (`X-Content-Type-Options`, `Content-Security-Policy`, `Strict-Transport-Security`)
- Malformed JSON handling (`400` expected, never `500`/`502`)
- OpenAPI 3.x contract discovery & property validation
- Non-object JSON body handling (`null`, `[]`)
- JSON report output with pass/warn/fail findings
