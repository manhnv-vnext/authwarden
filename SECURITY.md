# Security Policy

## Supported Versions

Only the [latest release](https://github.com/manhnv-vnext/authwarden/releases/latest) gets security fixes. There are no back-ports: please update before you report a problem.

## Reporting a Vulnerability

The AuthWarden team takes security seriously. If you believe you have found a security vulnerability in AuthWarden itself (for example ReDoS, path traversal, a way for a scanned repository to run code, or a secret that is not masked), please do **NOT** open a public issue.

Instead, please report it through **GitHub Private Vulnerability Reporting**: open the [Security tab](https://github.com/manhnv-vnext/authwarden/security/advisories/new) and click **Report a vulnerability**. Issues are public, so do not use them for this.

A vulnerable route that AuthWarden does not flag is a bug in a rule, not a vulnerability in the tool. Please open a normal [bug report](https://github.com/manhnv-vnext/authwarden/issues/new/choose) for it, without naming the project it affects.

### What to include in your report:
- A clear description of the vulnerability.
- Steps to reproduce or a minimal proof of concept (PoC).
- Potential impact and affected versions.

We will acknowledge receipt of your vulnerability report within 48 hours and provide a remediation timeline.

## Security Guarantees & Philosophy

AuthWarden is engineered with strict defensive security principles:
1. **Zero External Runtime Dependencies**: Installing AuthWarden pulls in no other npm package.
2. **No Telemetry**: A scan runs locally and makes no network request by default. Two options do: `--online` sends package names and versions to OSV.dev, and `--verify` sends each secret it found to its own provider. Source code is never sent.
3. **Safe Active Secret Verification**: Only performs non-destructive, read-only authentication probes (for example `GET /user` on GitHub and `GET /v1/balance` on Stripe). Never modifies account state.
4. **Auto-Redaction by Default**: All discovered secrets are masked in output (`sk_live_51M***...***`) to prevent accidental leaks in terminal logs or CI artifacts.
