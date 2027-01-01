# Security Policy

Provenra is a security tool, so we hold its own code to the standard it checks
for. Thank you for helping keep it and its users safe.

## Reporting a vulnerability

**Please report security issues privately, not in a public issue or pull
request.**

Use GitHub's private vulnerability reporting for this repository:

> **[Report a vulnerability](https://github.com/AliIbrahim996/sbvf/security/advisories/new)**
> — or, on the repository's **Security** tab, choose **Report a vulnerability**.

This opens a private advisory that only you and the maintainers can see. Please
include:

- what the issue is and which component it affects (see the scope below),
- the version or commit you tested,
- steps to reproduce, ideally a minimal proof of concept, and
- the impact you think it has.

We aim to acknowledge a report within **5 business days** and to keep you updated
as we work on a fix. If you have not heard back in that time, please send a
follow-up on the same advisory. We will credit reporters who want it once a fix
is released.

Please give us a reasonable chance to release a fix before disclosing an issue
publicly.

## Supported versions

Security fixes land on the **latest published release** (on
[PyPI](https://pypi.org/project/provenra/) and in the GitHub Releases). Please
reproduce on the latest release before reporting, and upgrade to pick up fixes.

## Scope

In scope — a security issue in how Provenra itself behaves:

- **Handling of untrusted input under scan** — cloning and reading a repository,
  a crafted file name or path, a decompression or path-traversal issue, or any
  way a scanned project could run code or escape the analyzer.
- **The dashboard and its API** (`ui/server.py`, the Next.js app) — authentication
  and authorization, the scan endpoints, and any injection or SSRF reachable
  through them.
- **Credential and data handling** — leaking a configured token, an API key, or
  source code to somewhere it should not go, including in logs or error output.
- **The MCP server and the Claude Code plugin** — anything that lets a scanned
  project or a crafted tool argument reach beyond the requested scan.
- **The review bot / GitHub Action** — privilege or secret exposure in CI.
- **Release artifacts** — integrity of the published package, the MCP server
  entry, or the build-provenance attestations.

Out of scope:

- **The deliberately vulnerable code under `testbed/` and the example lab apps.**
  These exist so Provenra has something to find; their vulnerabilities are the
  point, not a bug.
- **A missed detection or a false positive.** These matter to us, but they are
  detection-quality issues — please open a normal
  [issue](https://github.com/AliIbrahim996/sbvf/issues), not a security report.

## Running Provenra safely

Provenra's optional **live confirmation** step sends real attack payloads (SQL
injection, XSS, command injection, and the like) to the target it is pointed at,
to prove a finding is exploitable rather than guess. Only run it against a target
you are authorized to test. Point it at your own application, a local lab, or a
system you have written permission to assess — never a third party's.

The dashboard is built for local, single-user use. By default it binds to
`127.0.0.1` (port 8080, overridable with `SBVF_UI_HOST`/`SBVF_UI_PORT`) and rejects
any request whose `Host` header is not localhost, as a DNS-rebinding guard. It has
optional multi-user authentication, but that is active only when a database with
auth is configured; with no database it runs unauthenticated as a single user. If
you bind it to a non-local address, put it behind your own authentication and
review the defaults in the [README](README.md) first.

## Verifying a release

Since 1.23.0, every released `provenra` wheel and sdist carries two separate
attestations: a **GitHub build-provenance** attestation, and a **PyPI**
[PEP 740](https://peps.python.org/pep-0740/) attestation generated under Trusted
Publishing. The CycloneDX SBOMs attached to each release are attested the same way.

Verify the GitHub build-provenance attestation with the GitHub CLI:

```
gh attestation verify provenra-<version>-py3-none-any.whl --repo AliIbrahim996/sbvf
```

PyPI shows its own attestations for each file on the project's release page.
