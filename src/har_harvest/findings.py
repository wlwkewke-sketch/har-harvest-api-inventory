"""Finding rules over parsed HAR entries.

Every rule merges repeat hits on the same operation into one finding
carrying the count and evidence. Values are never stored: token evidence
is a length bucket plus a truncated SHA-256 fingerprint, cookie evidence
is the cookie name and which attributes were missing.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field

from har_harvest.har import ParsedEntry, header_values

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

_TIER_A_JOINED = frozenset(
    {
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "authtoken",
        "bearertoken",
        "apitoken",
        "privatetoken",
        "apikey",
        "xapikey",
        "secret",
        "clientsecret",
        "password",
        "passwd",
        "sessionid",
        "jsessionid",
        "phpsessid",
        "aspnetsessionid",
        "jwt",
        "sessiontoken",
        "sid",
        "signature",
        "privatekey",
        "authorization",
        "apisecret",
        "secretapi",
    }
)
_TIER_A_SEGMENTS = frozenset(
    {"access", "refresh", "auth", "session", "password", "passwd", "secret"}
)
_SESSION_SEGMENTS = frozenset(
    {"session", "sessionid", "sid", "sess", "jsessionid", "phpsessid"}
)
_SESSION_JOINED = frozenset(
    {
        "session",
        "sessionid",
        "sid",
        "sess",
        "jsessionid",
        "phpsessid",
        "aspnetsessionid",
        "sessiontoken",
        "accesstoken",
        "refreshtoken",
        "authtoken",
        "bearer",
        "jwt",
    }
)
_JWT_SHAPE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")


def _segments(name: str) -> list[str]:
    """Split a parameter/cookie name into whole word segments.

    Splits on non-alphanumeric characters and on camelCase boundaries,
    so ``myAccessToken`` yields ``my/access/token`` while ``monkey``
    stays one segment and never matches ``key``.
    """
    segments: list[str] = []
    for piece in re.split(r"[^A-Za-z0-9]+", name):
        if not piece:
            continue
        start = 0
        for index in range(1, len(piece)):
            prev, curr = piece[index - 1], piece[index]
            nxt = piece[index + 1] if index + 1 < len(piece) else ""
            boundary = (prev.islower() or prev.isdigit()) and curr.isupper()
            boundary = boundary or (
                prev.isupper() and curr.isupper() and nxt.islower()
            )
            if boundary:
                segments.append(piece[start:index].lower())
                start = index
        segments.append(piece[start:].lower())
    return [segment for segment in segments if segment]


def is_loopback_host(host: str) -> bool:
    """True for localhost names and loopback IP literals (with any port)."""
    text = host.strip().lower()
    if text.startswith("["):
        end = text.find("]")
        candidate = text[1:end] if end != -1 else text
    elif text.count(":") == 1:
        candidate = text.rsplit(":", 1)[0]
    else:
        candidate = text
    candidate = candidate.rstrip(".")
    if candidate == "localhost" or candidate.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


def secret_param_tier(name: str) -> str | None:
    """Classify a query parameter name: 'A' (credential-like), 'B', or None.

    Matching is anchored on whole name segments, so ``monkey`` and
    ``keyboard`` never match, while ``access_token`` and ``X-Api-Key``
    style names do.
    """
    segments = _segments(name)
    if not segments:
        return None
    joined = "".join(segments)
    if joined in _TIER_A_JOINED or segments == ["token"] or segments == ["auth"]:
        return "A"
    if "password" in segments or "passwd" in segments:
        # password_hint is a hint answer, not the credential itself.
        return None if "hint" in segments else "A"
    if "secret" in segments and (
        "access" in segments or "client" in segments or "api" in segments
    ):
        return "A"
    if segments[-1] == "signature":
        return "A"
    if any(segment in _TIER_A_SEGMENTS for segment in segments) and (
        "token" in segments
        or joined.startswith(("access", "refresh", "session", "client"))
        or (
            segments[0] in _TIER_A_SEGMENTS
            and len(segments) > 1
            and segments[-1] in {"token", "key", "id", "secret", "value"}
        )
    ):
        return "A"
    if segments[0] in {"public", "cache"} and segments[-1] == "key":
        return None
    if "private" in segments and segments[-1] in {"key", "token", "secret"}:
        return "A"
    if len(segments) >= 2 and segments[-1] in {"token", "key", "secret", "password", "passwd"}:
        # csrf_token and friends: real tokens, lower stakes than access tokens.
        return "B"
    return None


def is_session_cookie(name: str) -> bool:
    segments = _segments(name)
    if not segments:
        return False
    joined = "".join(segments)
    if joined in _SESSION_JOINED:
        return True
    if any(segment in _SESSION_SEGMENTS for segment in segments):
        return True
    return "auth" in segments and "token" in segments


def looks_like_secret(value: str, tier: str) -> bool:
    if _JWT_SHAPE.match(value) and len(value) >= 20:
        return True
    if len(value) >= 20:
        return True
    if len(value) < 12:
        return False
    classes = sum(
        [
            any(c.islower() for c in value),
            any(c.isupper() for c in value),
            any(c.isdigit() for c in value),
            any(not c.isalnum() for c in value),
        ]
    )
    return classes >= 2


def _normalize_origin(origin: str) -> str:
    """Lowercase an Origin value and drop an explicit default port."""
    text = origin.strip().lower()
    match = re.fullmatch(r"(https?)://([^/:]+)(?::(\d+))?/?", text)
    if not match:
        return text
    scheme, host_part, port = match.groups()
    default_port = "443" if scheme == "https" else "80"
    if port and port != default_port:
        return f"{scheme}://{host_part}:{port}"
    return f"{scheme}://{host_part}"


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    method: str
    host: str
    path: str
    evidence: dict
    why: str
    remediation: str

    def to_dict(self) -> dict:
        return {
            "id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "operation": {"method": self.method, "host": self.host, "path": self.path},
            "evidence": self.evidence,
            "why": self.why,
            "remediation": self.remediation,
        }


def finding_key(finding: Finding) -> tuple[str, str, str, str, str]:
    """Stable identity for one finding across two captures.

    Rule, operation, and the named parameter or cookie when the rule
    carries one. Severity is deliberately excluded so a finding that
    gets worse stays the same finding and shows up as an escalation.
    """
    discriminator = ""
    for field_name in ("parameter", "cookie"):
        value = finding.evidence.get(field_name)
        if isinstance(value, str) and value:
            discriminator = value
            break
    return (finding.rule_id, finding.method, finding.host, finding.path, discriminator)


@dataclass
class _Agg:
    count: int = 0
    shapes: Counter = field(default_factory=Counter)
    fingerprints: set[str] = field(default_factory=set)
    flags: Counter = field(default_factory=Counter)
    values: set[str] = field(default_factory=set)


class FindingAccumulator:
    """Collects per-operation rule evidence, one entry at a time."""

    def __init__(self) -> None:
        self._tokens: dict[tuple, _Agg] = {}
        self._cookies: dict[tuple, _Agg] = {}
        self._cors: dict[tuple, _Agg] = {}
        self._http: dict[tuple, _Agg] = {}
        self._userinfo: dict[tuple, _Agg] = {}
        self._reflected_origins_by_host: dict[str, set[str]] = {}

    # -- per-entry observation -------------------------------------------

    def observe(
        self,
        entry: ParsedEntry,
        op_key: tuple[str, str, str],
        *,
        has_auth: bool,
        has_cookie: bool,
    ) -> None:
        method, host, path = op_key

        for name, value in [*entry.query_params, *entry.fragment_params]:
            tier = secret_param_tier(name)
            if tier is None or value == "":
                continue
            key = (op_key, name, tier)
            agg = self._tokens.setdefault(key, _Agg())
            agg.count += 1
            if _JWT_SHAPE.match(value) and len(value) >= 20:
                agg.shapes["jwt-shaped"] += 1
            elif looks_like_secret(value, tier):
                agg.shapes["long-token"] += 1
            else:
                agg.shapes["short-value"] += 1
            fingerprint = hashlib.sha256(value.encode("utf-8", "ignore")).hexdigest()[:8]
            agg.fingerprints.add(f"sha256:{fingerprint},len={len(value)}")

        for cookie in entry.response_cookies:
            session_like = is_session_cookie(cookie.name)
            base_key = (op_key, cookie.name)
            raw_same_site = (cookie.same_site or "").strip().lower()
            # An unrecognised SameSite value is ignored by browsers and
            # falls back to the default, so it counts as not set.
            same_site = raw_same_site if raw_same_site in {"strict", "lax", "none"} else ""
            if same_site == "none" and not cookie.secure:
                # Report the specific pairing once instead of cascading
                # COOKIE_NO_SECURE on top of it for the same cookie.
                agg = self._cookies.setdefault(
                    base_key + ("COOKIE_SAMESITE_NONE_NO_SECURE",), _Agg()
                )
                agg.count += 1
                agg.flags["session_like" if session_like else "other"] += 1
            elif not cookie.secure:
                agg = self._cookies.setdefault(base_key + ("COOKIE_NO_SECURE",), _Agg())
                agg.count += 1
                agg.flags["session_like" if session_like else "other"] += 1
            if session_like and not cookie.http_only:
                agg = self._cookies.setdefault(base_key + ("COOKIE_NO_HTTPONLY",), _Agg())
                agg.count += 1
                agg.flags["session_like"] += 1
            if session_like and not same_site:
                agg = self._cookies.setdefault(base_key + ("COOKIE_NO_SAMESITE",), _Agg())
                agg.count += 1
                agg.flags["session_like"] += 1

        self._observe_cors(entry, op_key, has_auth=has_auth, has_cookie=has_cookie)

        if entry.url_has_userinfo:
            agg = self._userinfo.setdefault(op_key, _Agg())
            agg.count += 1
            if entry.url_has_password:
                agg.flags["with_password"] += 1

        if entry.scheme in {"http", "ws"}:
            agg = self._http.setdefault(op_key, _Agg())
            agg.count += 1
            if has_auth or entry.url_has_userinfo:
                agg.flags["with_auth"] += 1
            if has_cookie:
                agg.flags["with_cookie"] += 1

    def _observe_cors(
        self,
        entry: ParsedEntry,
        op_key: tuple[str, str, str],
        *,
        has_auth: bool,
        has_cookie: bool,
    ) -> None:
        host = op_key[1]
        acao_values = header_values(entry.response_headers, "access-control-allow-origin")
        if not acao_values:
            return
        credentials = any(
            value.strip().lower() == "true"
            for value in header_values(
                entry.response_headers, "access-control-allow-credentials"
            )
        )
        origins = header_values(entry.request_headers, "origin")
        request_origin = _normalize_origin(origins[0]) if origins else ""
        for acao in acao_values:
            value = acao.strip()
            rule: str | None = None
            kind = ""
            if value == "*":
                kind = "wildcard"
                if credentials:
                    rule = "CORS_WILDCARD_CREDENTIALS"
            elif value.lower() == "null":
                kind = "null-origin"
                if credentials:
                    rule = "CORS_NULL_ORIGIN_CREDENTIALS"
            elif request_origin and _normalize_origin(value) == request_origin:
                kind = "reflected-origin"
                if credentials:
                    rule = "CORS_REFLECTED_ORIGIN_CREDENTIALS"
                    self._reflected_origins_by_host.setdefault(host, set()).add(
                        request_origin
                    )
            if rule is None:
                continue
            agg = self._cors.setdefault((op_key, rule), _Agg())
            agg.count += 1
            agg.values.add(kind)
            if has_auth:
                agg.flags["request_had_auth_header"] += 1
            if has_cookie:
                agg.flags["request_had_cookie"] += 1
            if credentials:
                agg.flags["credentials_true"] += 1

    # -- finalisation -----------------------------------------------------

    def findings(self, operations: list[dict]) -> list[Finding]:
        results: list[Finding] = []

        for (op_key, param, tier), agg in self._tokens.items():
            method, host, path = op_key
            jwt_like = agg.shapes.get("jwt-shaped", 0) > 0
            long_like = agg.shapes.get("long-token", 0) > 0
            if tier == "A" and (jwt_like or long_like):
                severity = "HIGH"
            elif tier == "A":
                severity = "MEDIUM"
            elif jwt_like or long_like:
                severity = "MEDIUM"
            else:
                severity = "LOW"
            results.append(
                Finding(
                    rule_id="TOKEN_IN_URL",
                    severity=severity,
                    title=f"Credential-like parameter in URL: {param}",
                    method=method,
                    host=host,
                    path=path,
                    evidence={
                        "parameter": param,
                        "tier": tier,
                        "occurrences": agg.count,
                        "value_shapes": dict(sorted(agg.shapes.items())),
                        "fingerprints": sorted(agg.fingerprints)[:5],
                    },
                    why=(
                        "Values in URLs land in proxy and server logs, browser "
                        "history, analytics, and Referer headers sent to third "
                        "parties. Anyone with log access can replay them until "
                        "they expire."
                    ),
                    remediation=(
                        "Move the credential to the Authorization header or a "
                        "cookie, shorten its lifetime, and scrub it from logs."
                    ),
                )
            )

        for (op_key, cookie_name, rule), agg in self._cookies.items():
            method, host, path = op_key
            session_like = agg.flags.get("session_like", 0) > 0
            if rule == "COOKIE_NO_SECURE":
                severity = "HIGH" if session_like else "MEDIUM"
                kind = "Session" if session_like else "Cookie"
                title = f"{kind} set without Secure: {cookie_name}"
                why = (
                    "Without Secure the browser will send this cookie over "
                    "plain HTTP too, so a network attacker can capture and "
                    "reuse it."
                    if session_like
                    else "Without Secure the browser will send this cookie over plain HTTP."
                )
                fix = "Set the Secure attribute (and serve the site over HTTPS only)."
            elif rule == "COOKIE_NO_HTTPONLY":
                severity = "MEDIUM"
                title = f"Session cookie readable from JavaScript: {cookie_name}"
                why = (
                    "Without HttpOnly, any script running on the page - "
                    "including injected XSS - can read the session cookie "
                    "and exfiltrate it."
                )
                fix = "Set HttpOnly on cookies that JavaScript never needs to read."
            elif rule == "COOKIE_SAMESITE_NONE_NO_SECURE":
                severity = "HIGH" if session_like else "LOW"
                title = f"SameSite=None cookie without Secure: {cookie_name}"
                why = (
                    "Cross-site cookies are the CSRF-relevant case. Browsers "
                    "reject SameSite=None without Secure, which usually means "
                    "the attribute set was never checked."
                )
                fix = (
                    "Pair SameSite=None with Secure, or use Lax/Strict if "
                    "cross-site sending is not required."
                )
            else:  # COOKIE_NO_SAMESITE
                severity = "LOW"
                title = f"Session cookie without SameSite: {cookie_name}"
                why = (
                    "SameSite is not set explicitly. Modern browsers default "
                    "to Lax, but the declared policy is unknown and older "
                    "clients may send the cookie cross-site."
                )
                fix = "Set SameSite=Lax (or Strict) explicitly on session cookies."
            results.append(
                Finding(
                    rule_id=rule,
                    severity=severity,
                    title=title,
                    method=method,
                    host=host,
                    path=path,
                    evidence={
                        "cookie": cookie_name,
                        "session_like": session_like,
                        "occurrences": agg.count,
                    },
                    why=why,
                    remediation=fix,
                )
            )

        for (op_key, rule), agg in self._cors.items():
            method, host, path = op_key
            had_auth = agg.flags.get("request_had_auth_header", 0) > 0
            had_cookie = agg.flags.get("request_had_cookie", 0) > 0
            kind = sorted(agg.values)[0] if agg.values else "unknown"
            if rule == "CORS_WILDCARD_CREDENTIALS":
                severity = "HIGH" if (had_auth or had_cookie) else "MEDIUM"
                title = "Wildcard CORS origin with credentials allowed"
                why = (
                    "Access-Control-Allow-Origin is * while credentials are "
                    "allowed. Browsers refuse credentialed reads with a "
                    "wildcard, but the configuration signals the API was "
                    "meant to be callable cross-origin with ambient "
                    "authority, and non-browser clients ignore the limit."
                )
                fix = "Replace * with an explicit allow-list of trusted origins."
            elif rule == "CORS_REFLECTED_ORIGIN_CREDENTIALS":
                # Reflecting one captured Origin with credentials is also
                # exactly how a correct allow-list behaves, so a single
                # reflected origin is a lead to confirm, not proof. Two
                # or more distinct reflected origins on one host is much
                # stronger evidence the server reflects arbitrary values.
                distinct_origins = len(self._reflected_origins_by_host.get(host, set()))
                severity = "HIGH" if distinct_origins >= 2 else "MEDIUM"
                title = "Reflected Origin allowed with credentials"
                why = (
                    "The response reflects the request Origin and allows "
                    "credentials. If the server reflects arbitrary origins, "
                    "any website can make authenticated cross-origin calls "
                    "and read the responses as the victim; a single "
                    "reflected origin in a capture can also be a correct "
                    "allow-list, so test it with an unrelated Origin."
                )
                fix = (
                    "Allow-list specific origins; never reflect arbitrary "
                    "Origin values on credentialed responses."
                )
            else:
                severity = "MEDIUM"
                title = "Null origin allowed with credentials"
                why = (
                    "Access-Control-Allow-Origin: null is matched by sandboxed "
                    "frames and redirects from opaque origins, widening who "
                    "can call this API with credentials."
                )
                fix = "Replace null with an explicit allow-list of trusted origins."
            evidence = {
                "policy_type": kind,
                "occurrences": agg.count,
                "request_had_auth_header": had_auth,
                "request_had_cookie": had_cookie,
            }
            if rule == "CORS_REFLECTED_ORIGIN_CREDENTIALS":
                evidence["distinct_reflected_origins"] = len(
                    self._reflected_origins_by_host.get(host, set())
                )
            results.append(
                Finding(
                    rule_id=rule,
                    severity=severity,
                    title=title,
                    method=method,
                    host=host,
                    path=path,
                    evidence=evidence,
                    why=why,
                    remediation=fix,
                )
            )

        for op_key, agg in self._userinfo.items():
            method, host, path = op_key
            with_password = agg.flags.get("with_password", 0)
            severity = "HIGH" if with_password else "MEDIUM"
            results.append(
                Finding(
                    rule_id="USERINFO_IN_URL",
                    severity=severity,
                    title="Credentials in URL userinfo",
                    method=method,
                    host=host,
                    path=path,
                    evidence={
                        "occurrences": agg.count,
                        "with_password": with_password,
                    },
                    why=(
                        "A username (and sometimes a password) was embedded in "
                        "the URL userinfo. URLs land in proxy and server logs "
                        "and browser history, where anyone with log access "
                        "can reuse the credentials until they change."
                    ),
                    remediation=(
                        "Move credentials to the Authorization header, strip "
                        "userinfo from URLs, and scrub it from logs."
                    ),
                )
            )

        for op_key, agg in self._http.items():
            method, host, path = op_key
            with_auth = agg.flags.get("with_auth", 0)
            with_cookie = agg.flags.get("with_cookie", 0)
            loopback = is_loopback_host(host)
            if loopback:
                # Cleartext to localhost never leaves the machine; this
                # is a development setup, not an on-path exposure.
                severity = "INFO"
            else:
                severity = "HIGH" if (with_auth or with_cookie) else "LOW"
            if loopback and (with_auth or with_cookie):
                title = "Authenticated request over a cleartext loopback scheme"
                why = (
                    "Credentials or cookies were sent over http:// or ws:// "
                    "to a loopback host. Loopback traffic stays on this "
                    "machine, so the on-path risk does not apply the way it "
                    "does for a reachable host."
                )
                fix = "No change needed for local development; use HTTPS for any reachable host."
            elif with_auth or with_cookie:
                title = "Authenticated request over a cleartext scheme"
                why = (
                    "Credentials or cookies were sent over http:// or ws://, "
                    "where any on-path observer can read and replay them."
                )
                fix = (
                    "Redirect to HTTPS, set HSTS, and mark cookies Secure so "
                    "credentials never travel in cleartext."
                )
            elif loopback:
                title = "Operation observed over a cleartext loopback scheme"
                why = (
                    "This endpoint was fetched over http:// or ws:// on a "
                    "loopback host. Loopback traffic stays on this machine; "
                    "the finding is recorded only for completeness."
                )
                fix = "No change needed for local development; use HTTPS for any reachable host."
            else:
                title = "Operation observed over a cleartext scheme"
                why = (
                    "This endpoint was fetched over http:// or ws://. No "
                    "credentials were seen on these requests, but responses "
                    "can be tampered with in transit and cleartext URLs "
                    "invite downgrade."
                )
                fix = "Serve the endpoint over HTTPS and redirect http to https."
            results.append(
                Finding(
                    rule_id="PLAINTEXT_HTTP",
                    severity=severity,
                    title=title,
                    method=method,
                    host=host,
                    path=path,
                    evidence={
                        "occurrences": agg.count,
                        "with_auth_header": with_auth,
                        "with_cookie": with_cookie,
                        "loopback": loopback,
                    },
                    why=why,
                    remediation=fix,
                )
            )

        for op in operations:
            auth = op.get("auth", {})
            none_count = int(auth.get("none", 0))
            authed = sum(int(v) for k, v in auth.items() if k != "none")
            if none_count > 0 and authed > 0:
                results.append(
                    Finding(
                        rule_id="AUTH_INCONSISTENT",
                        severity="INFO",
                        title="Same operation seen with and without auth",
                        method=str(op.get("method", "")),
                        host=str(op.get("host", "")),
                        path=str(op.get("path", "")),
                        evidence={
                            "authenticated": authed,
                            "anonymous": none_count,
                            "auth_types": {
                                k: v for k, v in sorted(auth.items()) if k != "none"
                            },
                        },
                        why=(
                            "This endpoint answered both authenticated and "
                            "unauthenticated requests in the capture. It may "
                            "be intentionally public, or authentication may "
                            "not be enforced on every path."
                        ),
                        remediation=(
                            "Confirm the operation is meant to be public; if "
                            "it should require auth, test the anonymous "
                            "variant explicitly."
                        ),
                    )
                )

        results.sort(
            key=lambda f: (
                SEVERITY_RANK.get(f.severity, 9),
                f.rule_id,
                f.host,
                f.path,
                f.method,
            )
        )
        return results
