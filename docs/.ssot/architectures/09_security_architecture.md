# 09. Security Architecture

Last updated: 2026-12-25

[Architecture index and current contracts](00_INDEX.md)

## Trust Boundaries
- Default communication is localhost (127.0.0.1)
- Enforcing explicit `instance_id` at the central server mitigates misrouting/confusion

## IDA HTTP Protections
See the [HTTP handler](../../../src/ida_multi_mcp/ida_mcp/http.py) for request checks and the default local CORS policy.
- `/config` POST: Origin validation
- `/config.html` GET: Host validation
- CSP + X-Frame-Options applied
- CORS policy: `unrestricted | local | direct`

## Explicit Risks
- Unsafe tools (`@unsafe`): high-risk such as debugging, memory writes, `py_eval`
- Exposure can be controlled via extension gating (`@ext`)

## Residual Risks
- Local-host threat model (malicious code within the same user session)
- Registry file tampering can poison routing
- Dependent on MCP client configuration file permissions/integrity
