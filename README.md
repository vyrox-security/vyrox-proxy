![Vyrox Proxy Banner](assets/vyrox-proxy-banner.png)

![Licence](https://img.shields.io/badge/licence-MIT-2ea44f?style=flat-square)
![Build](https://img.shields.io/badge/build-passing-2ea44f?style=flat-square)
![Version](https://img.shields.io/badge/version-v0.1.0-005cc5?style=flat-square)
![Platform](https://img.shields.io/badge/platform-rust-b7410e?style=flat-square)

**Vyrox is the autonomous, auditable action layer for security operations.**

The proxy is the containment execution boundary for Vyrox, implemented as a small Rust service that receives signed action requests and calls endpoint security APIs only after boundary checks pass. It exists as a separate repository because the open-core model depends on it: this proxy is MIT licensed so CISOs in zero-trust mode can audit exactly what code is allowed to isolate a host, kill a process, or block a hash before deploying anything else.

Website: [vyrox.dev](https://vyrox.dev)

## Why This Exists

The proxy is where side effects happen. The rest of the system can classify alerts incorrectly and produce embarrassment; this component can interrupt production workloads if implemented poorly. That is why it is isolated from the triage stack and kept intentionally narrow in scope.

This proxy is the open, customer-auditable component that executes the containment instructions Vyrox has decided on: signed, rate-limited, and written to a tamper-evident audit log. Actions run under the customer's policy, human approval by default, autonomous only where the customer has explicitly turned it on and the action is reversible.

Rust is used here for memory safety and predictable runtime behavior in a service that should fail closed, not fail interestingly. Request authentication is HMAC-SHA256 so callers can be verified without introducing expensive key exchange machinery in the alpha phase.

Rate limiting exists because compromised credentials plus high automation is a bad combination. The append-only audit log exists because every action should be attributable, reviewable, and boring to investigate months later.

## Architecture

```text
[Python backend]
	|
	| POST /execute + X-Vyrox-Signature
	v
[HMAC verify] --fail--> [401]
	|
	v
[Rate limiter] --exceeded--> [429]
	|
	v
[Action dispatcher]
	|\
	| +--> [Audit log append]
	|
	+--> [action unsupported by provider] -> [501]
	|
	+--> [per-tenant edr_credentials] -> [tenant's EDR API call] -> [response]
	|        (a demo tenant's base_url points at the bundled mock EDR)
	|
	+--> [no usable credentials] -> [EDR_PROVIDER fallback] -> [response]
	         (noop by default: logs the intent, calls nothing)
```

The proxy always dispatches. There is no DRY_RUN switch. Which EDR it calls comes from the per-tenant `edr_credentials` in the signed request, so a demo tenant whose credentials point at the bundled mock EDR runs the same execute and rollback path against a simulated fleet. The signed `simulated` flag marks such an action in the audit entry and the response (`{"status": ..., "simulated": ...}`); it does not change what the proxy does. A request with no usable credentials falls back to `EDR_PROVIDER`, which is meant for local dev and CI.

## Quickstart

Prerequisites:

1. Rust stable toolchain
2. Docker and Docker Compose
3. A local `.env` file with proxy variables

1. Start the local stack using the compose file in `vyrox-deploy`.

```bash
# Start ingestion, worker, Discord bot, and proxy from the shared compose file
docker compose -f ../vyrox-deploy/docker-compose.yml up -d
```

2. Run proxy tests locally.

```bash
# Execute the Rust test suite in single-thread mode for deterministic IO tests
cargo test -- --test-threads=1
```

3. Run lint and formatting checks.

```bash
# Enforce zero clippy warnings and formatting compliance
cargo clippy -- -D warnings
cargo fmt -- --check
```

## Configuration

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| VYROX_PROXY_SECRET | Yes, unless VYROX_HMAC_SECRET is set | None | Dedicated request signing key, preferred over `VYROX_HMAC_SECRET`. In production the key in use must be at least 32 bytes or the proxy refuses to start [secret] |
| VYROX_HMAC_SECRET | Fallback | None | Shared signing key, used (with a warning) only when `VYROX_PROXY_SECRET` is unset. The proxy refuses to start if neither is set [secret] |
| VYROX_ENV / ENVIRONMENT | No | None | Either set to `production` turns on the fail-closed boot checks: signing key length and a required Redis nonce store |
| AUDIT_LOG_PATH | No | ./audit.jsonl | Append-only JSONL audit log output path |
| BIND_ADDR | No | 0.0.0.0:3000 | Listen address. Plain HTTP on a non-loopback address refuses to start unless `ALLOW_INSECURE=true` |
| TLS_CERT_PATH | No | None | PEM certificate. Set together with `TLS_KEY_PATH` to serve TLS directly; setting only one of the two fails boot |
| TLS_KEY_PATH | No | None | PEM private key, paired with `TLS_CERT_PATH` |
| ALLOW_INSECURE | No | false | Acknowledges plain HTTP on a non-loopback `BIND_ADDR`, for running behind a TLS-terminating reverse proxy |
| REDIS_URL | No | None | Redis connection URL for the durable, shared nonce/replay store. When set, request de-duplication survives a restart and works across multiple proxy instances. When unset, the proxy refuses to start unless `VYROX_PROXY_ALLOW_EPHEMERAL_NONCE` is set. `rediss://` URLs use TLS. |
| NONCE_REDIS_URL | No | None | Overrides `REDIS_URL` for the nonce store only |
| NONCE_RETENTION_SECONDS | No | 600 | How long a processed `request_id` is remembered (Redis key TTL) |
| VYROX_PROXY_ALLOW_EPHEMERAL_NONCE | No | false | Accepts the in-memory nonce store (single process, lost on restart) when no Redis URL is set. Dev and CI only; ignored in production |
| RATE_LIMIT_PER_TENANT | No | 50 | Requests per second allowed per tenant before that tenant gets 429s. Other tenants are unaffected. |
| RATE_LIMIT_GLOBAL | No | 1000 | Global requests-per-second safety ceiling across all callers, checked before signature verification to shed floods |
| EDR_PROVIDER | No | noop | Fallback EDR, used only when a request carries no usable per-tenant `edr_credentials`. `noop` logs the intent and calls nothing; `crowdstrike` uses the `CROWDSTRIKE_*` variables. Any other value fails boot |
| CROWDSTRIKE_BASE_URL | No | https://api.crowdstrike.com | Falcon API base URL for the `crowdstrike` fallback |
| CROWDSTRIKE_CLIENT_ID | With EDR_PROVIDER=crowdstrike | None | Falcon OAuth2 client id for the fallback |
| CROWDSTRIKE_CLIENT_SECRET | With EDR_PROVIDER=crowdstrike | None | Falcon OAuth2 client secret for the fallback [secret] |
| EDR_HTTP_TIMEOUT_SECS | No | 30 | Timeout in seconds for each EDR HTTP call |
| SENTRY_DSN | No | None | Sentry error reporting. Unset disables it. EDR response bodies are scrubbed before an event is sent |
| SENTRY_ENVIRONMENT | No | None | Environment tag on Sentry events |
| RUST_LOG | No | error | Log filter (`tracing` env-filter syntax), e.g. `info` to see dispatch and boot logs |

## Request Authentication

All requests to `/execute` must include a valid HMAC-SHA256 signature in the `X-Vyrox-Signature` header:

```
X-Vyrox-Signature: sha256=<hex-encoded-hmac-signature>
```

The signature must be computed using the shared `VYROX_HMAC_SECRET` over the raw request body. The `sha256=` prefix is required.

## Contributing

Contributions are most useful in tests, input validation hardening, error-path behavior, and documentation improvements that remove ambiguity in the execution contract. Bug reports with reproducible requests and signatures are especially valuable.

Do not submit changes that weaken HMAC verification, bypass the rate limiter, or add unsafe Rust without a written security justification. New action types require threat review and audit-log coverage before discussion moves past draft.

See CONTRIBUTING.md for the full process. The project is in alpha and external contributions are accepted selectively for security-critical paths.

Security contact: security@vyrox.dev

## Licence

MIT License
Copyright (c) 2026 Vyrox Security, Inc.
