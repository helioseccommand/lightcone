# lightcone

DNS-pinned, Fernet-custodied, Redis-metered dual-port model gateway for Heliosphere agent runs,
written in slim Rust (`#![forbid(unsafe_code)]`, no `tokio`, no `hyper`, no `reqwest`, no `openssl-sys`).

- **License:** [GPL-3.0-only](LICENSE)
- **Trademark Policy:** [TRADEMARKS.md](TRADEMARKS.md)
- **Security Policy:** [SECURITY.md](SECURITY.md)

## Architecture

- **Agent Surface (`:8810`)**: Authenticates per-run bearer credentials (`run-<uuid>:<token>`) against
  Redis `agent:model:policy:<run_id>` on every request, resolves per-run grants from the platform,
  rebuilds requests from strict dialect allowlists (Anthropic Messages, OpenAI Chat Completions,
  OpenAI Responses), reserves worst-case budget atomically via Redis Lua before forwarding, relays
  SSE streams unbuffered with keep-alives and hold renewal, settles actual usage, and enforces
  budget/guardrail latches and `autonomy:emergency_stop`.
- **Admin Surface (`:8811`)**: Health endpoint (`GET /healthz`) and constant-time bearer-authenticated
  counts-only metrics (`GET /stats`, guarded by `MODEL_GATEWAY_ADMIN_TOKEN`).
- **Custody**: Wire-compatible with Python `cryptography.fernet.Fernet` (`PBKDF2-HMAC-SHA256`,
  200,000 iterations, AES-128-CBC + HMAC-SHA256 + PKCS7, constant-time MAC check), failing closed
  with zero fallback to `SECRET_KEY`.
- **Dial Policy**: Delegates outbound URL validation and DNS-pinned resolution to `mesosphere`,
  enforcing `MODEL_GATEWAY_INTERNAL_ALLOW`, optional `MODEL_GATEWAY_UPSTREAM_PROXY`, additive custom
  CA trust (`AGENT_CA_BUNDLE`), and `TLS_VERIFY_MODE`.
- **Third-Party Guardrail Routes**: Supports `cloudflare_ai_gateway` and `generic` routes with zero
  fallback to direct provider addresses, Cloudflare block code detection (`2016/2017/2029/2030`) and
  `cf-aig-dlp` verdicts, and buffered-to-SSE reframing when an inspecting gateway returns a whole body.

## Usage

```bash
# Run the dual-port gateway daemon (:8810 agent, :8811 admin)
lightcone

# Container healthcheck (checks loopback :8810 /healthz)
lightcone healthcheck
```

## Verification

```bash
./check.sh
gitleaks detect --no-banner --no-git --source . -c .gitleaks.toml
```
