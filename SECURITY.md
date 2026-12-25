# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| v0.1.0 | Yes |
| < v0.1.0 | No |

Versions before `v0.1.0` are not supported and should not be deployed.

## Reporting a Vulnerability

Do not open public GitHub issues for vulnerabilities.

Email: `security@vyrox.dev`

Subject format:

```text
SECURITY: <brief description>
```

Response SLA:

- Acknowledgement within 48 hours
- Initial triage within 7 days
- Patch timeline communicated within 14 days

PGP key available at https://vyrox.dev/.well-known/pgp-key.txt.

## Scope

In scope:

- HMAC bypass
- Rate limiter bypass
- Audit log tampering
- Action execution without approval
- Authentication weaknesses in the proxy

Out of scope:

- UI/UX concerns
- Physical-access attack scenarios
- Model hallucinations outside proxy execution logic

## Disclosure Policy

Vyrox follows coordinated disclosure. Reporters are credited in release notes unless anonymity is requested.

No bounty program is active during alpha.

## Known Limitations

- There is no DRY_RUN switch. The proxy always dispatches to the EDR named by the request's per-tenant credentials, so safety rests on human approval plus connector configuration. A demo tenant's credentials point at the bundled mock EDR, and its actions carry `simulated=true`, a label recorded in the audit entry and the response that does not change behaviour.
- A request with no usable per-tenant credentials falls back to `EDR_PROVIDER`, which defaults to `noop`: it logs the intent, calls no EDR, and still reports `executed`. That fallback is for dev and CI. The orchestrator refuses to sign a request for a real tenant whose stored credential is malformed, and a vendor that rejects the credentials surfaces as a 502.
- Infrastructure capacity constraints may affect throughput during burst loads.

These are operational constraints, not vulnerabilities.
