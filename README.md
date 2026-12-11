# har-harvest

[![CI](https://github.com/kayal-cyber/har-harvest/actions/workflows/ci.yml/badge.svg)](https://github.com/kayal-cyber/har-harvest/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Made by KAYAL](https://img.shields.io/badge/made%20by-KAYAL-0b7285)](https://github.com/kayal-cyber)
[![GitHub stars](https://img.shields.io/github/stars/kayal-cyber/har-harvest?style=social)](https://github.com/kayal-cyber/har-harvest)

> Turn a HAR capture into a deduplicated API inventory, a short findings
> list, and an OpenAPI 3.0 skeleton. Secret values never reach the output.

`har-harvest` reads HAR 1.2 files you already hold (Burp, browser, mobile
proxy exports) and groups them by host, method, and templated path. It is
fully offline, uses only the standard library, and sends nothing: no
requests, no replay. Header, cookie, query, and body values are reduced to
names, inferred types, and counts before anything is printed.

## Why another tool?

Burp and browser DevTools keep history inside their own UI, so getting a
deduplicated endpoint list for a report usually means spreadsheet work on a
file full of live credentials. Online HAR viewers solve the viewing problem
by asking you to upload that file. har-harvest does the grouping, path
templating, and cookie/CORS/token checks locally, keeps secret values out of
every output format, and can diff a retest capture against a baseline.

## Features

- Path templating: numeric, UUID, and long-hex segments become named
  parameters in any position (`/v1/users/42` and `/v1/users/<uuid>` merge
  into `/v1/users/{userId}`, and `/users/123/orders` templates to
  `/users/{userId}/orders`); slug segments merge only when at least three
  distinct values share the same slot on the same host (final segment, or
  a middle segment flanked by literal segments).
- Per-operation counts, status codes, auth types seen (bearer, basic,
  api-key header, cookie, token in URL), query and `X-*` header parameter
  names with inferred types, and request/response content types.
- Findings for tokens and userinfo in URLs, cookie flag gaps, CORS
  misconfigurations, cleartext schemes, and inconsistent auth (see the
  findings table below).
- Request body field names and types for JSON and form bodies. Body values
  are never copied to output.
- Output as a human table, JSON, Markdown, or CSV, plus an OpenAPI 3.0 spec
  built from observed operations and SARIF 2.1.0 findings for code
  scanning tools.
- Baseline diff with `--compare`: operations added or removed, plus
  findings added, resolved, or escalated since the baseline capture.
- Malformed entries are skipped, counted, and excluded from operations and
  findings. An unreadable or non-HAR file is one error, exit code 2.

## Installation

With [pipx](https://pipx.pypa.io/) (recommended for CLI tools):

```bash
pipx install git+https://github.com/kayal-cyber/har-harvest
```

Or from a clone:

```bash
git clone https://github.com/kayal-cyber/har-harvest
cd har-harvest
pip install .
```

## Usage

30-second start, using the bundled synthetic capture:

```bash
pip install .
har-harvest tests/fixtures/example.har
```

```bash
# Table output on stdout
har-harvest capture.har

# JSON output for scripts
har-harvest capture.har --json

# Table on stdout, plus spec and report files
har-harvest capture.har --openapi spec.json --markdown inventory.md --csv inventory.csv --sarif findings.sarif

# Diff a retest capture against a baseline
har-harvest retest.har --compare baseline.har --fail-on-diff

# Merge several captures, dropping a noisy host
har-harvest *.har --exclude-host static.example.invalid

har-harvest --help     # full option list
har-harvest --version
```

Options:

- `--format table|json|markdown|csv|openapi|sarif` chooses the primary output
  (`--json` is a shortcut for json). `-o FILE` writes it to a file instead
  of stdout.
- `--openapi FILE`, `--markdown FILE`, `--csv FILE`, `--sarif FILE`
  additionally write that format to a file.
- `--compare BASELINE_HAR` reports operations added or removed since the
  baseline capture, and findings added, resolved, or escalated. A finding
  is matched across captures by rule, operation, and parameter or cookie
  name, so two cookies on one operation stay distinct. `--fail-on-diff`
  also exits 1 when the operation sets differ or a HIGH finding is new or
  escalated to HIGH.
- `--host HOST` and `--exclude-host HOST` filter by host: exact,
  `*.example.com` wildcard (subdomains only, anchored on label boundaries),
  or a `host:port`, URL, or CIDR entry (scheme, port, and path are dropped).
  Both are repeatable. Filtered entries are counted in the output, never
  silently dropped.
- `--exit-zero` always exits 0 on success, for spec-only runs.

Exit codes: `0` no findings, `1` findings present (or a diff with
`--fail-on-diff`), `2` usage or parse error.

## Example output

Run on `tests/fixtures/example.har` (4 synthetic entries):

```bash
har-harvest tests/fixtures/example.har
```

```text
Verdict: 3 findings need attention (2 HIGH, 1 LOW).
Files: example.har - 4 entries parsed, 0 skipped
Hosts: api.example.invalid (4)
Note: HAR captures are sensitive. Values are redacted in all output; keep captures local.

OPERATIONS (3)
METHOD  HOST                 PATH                COUNT  STATUS CODES  AUTH
------  -------------------  ------------------  -----  ------------  ---------------------
POST    api.example.invalid  /v1/auth/login      1      200x1         nonex1
GET     api.example.invalid  /v1/reports         1      200x1         bearerx1, url-tokenx1
GET     api.example.invalid  /v1/users/{userId}  2      200x2         bearerx2

FINDINGS (3) (2 HIGH, 1 LOW)
[HIGH] COOKIE_NO_SECURE - POST api.example.invalid/v1/auth/login: Session set without Secure: session_id
  evidence: cookie=session_id; occurrences=1; session_like=True
  why: Without Secure the browser will send this cookie over plain HTTP too, so a network attacker can capture and reuse it.
  next step: Set the Secure attribute (and serve the site over HTTPS only).
[HIGH] TOKEN_IN_URL - GET api.example.invalid/v1/reports: Credential-like parameter in URL: access_token
  evidence: fingerprints=sha256:18429f7f,len=71; occurrences=1; parameter=access_token; tier=A; value_shapes=jwt-shapedx1
  why: Values in URLs land in proxy and server logs, browser history, analytics, and Referer headers sent to third parties. Anyone with log access can replay them until they expire.
  next step: Move the credential to the Authorization header or a cookie, shorten its lifetime, and scrub it from logs.
[LOW] COOKIE_NO_SAMESITE - POST api.example.invalid/v1/auth/login: Session cookie without SameSite: session_id
  evidence: cookie=session_id; occurrences=1; session_like=True
  why: SameSite is not set explicitly. Modern browsers default to Lax, but the declared policy is unknown and older clients may send the cookie cross-site.
  next step: Set SameSite=Lax (or Strict) explicitly on session cookies.
```

The first line is the verdict. Each finding then gives the operation (what),
evidence, why it matters, and a next step.

## Findings diff and SARIF

With `--compare baseline.har`, the diff section also lists findings added,
resolved, and escalated since the baseline, in table, JSON, and Markdown
output. Severity is not part of a finding's identity: a token that was
short in the baseline and long in the retest is one escalated finding
(MEDIUM to HIGH), not an added plus a resolved one.

`--sarif findings.sarif` (or `--format sarif`) writes the findings as
SARIF 2.1.0: one rule per rule id, HIGH and CRITICAL as `error`, MEDIUM
as `warning`, LOW and INFO as `note`. Token fingerprints are omitted
from SARIF evidence, since the file is meant to leave the machine for a
code scanning service. The partial fingerprint on each result is derived
from rule, operation, and parameter or cookie name, never from a value.

The command exits 1 because findings are present.

## Findings

| Rule | Severity | Meaning |
|---|---|---|
| `TOKEN_IN_URL` | HIGH for credential-like names (`access_token`, `api_key`, `password`, ...) with a long or JWT-shaped value; MEDIUM/LOW below that | Credential-like query or fragment parameter. Names match on whole segments (camelCase boundaries included), so `monkey` and `keyboard` are not flagged. Evidence is a truncated SHA-256 fingerprint and length only. |
| `USERINFO_IN_URL` | HIGH when a password is present, else MEDIUM | Username or password embedded in the URL (`https://user:pass@host/...`). Only counts are reported. |
| `COOKIE_NO_SECURE` | HIGH for session-like cookies, else MEDIUM | `Set-Cookie` without `Secure`. |
| `COOKIE_NO_HTTPONLY` | MEDIUM | Session-like cookie without `HttpOnly`. |
| `COOKIE_NO_SAMESITE` | LOW | Session-like cookie with no explicit `SameSite`. |
| `COOKIE_SAMESITE_NONE_NO_SECURE` | HIGH for session-like cookies, else LOW | `SameSite=None` without `Secure`. Reported once instead of cascading the generic missing-`Secure` finding. |
| `CORS_WILDCARD_CREDENTIALS` | HIGH when the request carried auth or a cookie, else MEDIUM | `Access-Control-Allow-Origin: *` with credentials allowed. |
| `CORS_REFLECTED_ORIGIN_CREDENTIALS` | MEDIUM for a single reflected origin (also matches a correct allow-list); HIGH when two or more distinct origins are reflected on one host | Response reflects the request `Origin` and allows credentials. Test with an unrelated Origin to confirm. |
| `CORS_NULL_ORIGIN_CREDENTIALS` | MEDIUM | `Access-Control-Allow-Origin: null` with credentials allowed. |
| `PLAINTEXT_HTTP` | HIGH with auth, cookie, or userinfo; else LOW; INFO for loopback hosts (`localhost`, `127.0.0.0/8`, `::1`) | Operation seen over `http://` or `ws://`. Loopback traffic never leaves the machine, so local development captures are noted, not rated HIGH. |
| `AUTH_INCONSISTENT` | INFO | Same operation seen with and without auth. May be public by design. |

Repeat hits on one operation merge into a single finding with an occurrence
count.

## Notes on templating and the OpenAPI spec

- Segments that look like identifiers become parameters: digits, UUIDs,
  hex strings of at least 16 chars containing a digit, and either form with
  a file extension (`123.json` keeps `.json`). A decimal such as `1.5` is
  not treated as an extension.
- Slug segments (blog post names and similar) template in the final path
  segment, or in a middle segment flanked by literal segments, only when
  at least three distinct values appear in the same slot on the same host,
  and never when a value is dotted, version-like (`v2`), or a reserved
  literal such as `me` or `settings`. Short middle values (locale-style
  slots such as `en`/`fr`/`de`) do not template.
- The OpenAPI spec records only what was observed: paths, standard methods,
  parameter names and inferred types, observed status codes in the
  100-599 range, and auth schemes per operation. No example or actual
  values are emitted. Operations with non-standard methods stay in the
  inventory but out of the spec, because OpenAPI path items only define the
  standard methods. The same path and method on two hosts becomes one
  operation in the spec (OpenAPI paths are global, not per-host); the
  description notes the extra host, parameters and request-body fields
  are unioned, and both hosts stay listed under `servers`.

## Development

```bash
pip install -e ".[dev]"
ruff check .
python -m pytest -q
```

## Legal & ethical use

Use this tool only on systems you own or are explicitly authorized to test,
with written permission from the system owner. Unauthorized testing may be
illegal in your jurisdiction and can cause harm. The authors accept no
responsibility for misuse. When in doubt, ask the asset owner first and
document the authorization and scope before running anything.

## Disclaimer

This software is provided as is, without warranty of any kind. Use it only
for authorized security testing and education on systems you own or have
explicit permission to test. The author takes no responsibility for misuse
or damage caused by this software. You are responsible for having
permission and for complying with applicable laws and regulations.

## License

MIT — see [LICENSE](LICENSE).

---

If har-harvest helped you, please give it a star on GitHub to support the project: https://github.com/kayal-cyber/har-harvest

Made by [KAYAL](https://github.com/kayal-cyber)
