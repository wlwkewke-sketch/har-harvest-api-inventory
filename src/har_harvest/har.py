"""Tolerant HAR 1.2 parsing.

Only the fields needed for an inventory are kept. Secret values stay in
memory for classification (length/shape only) and are never copied into
reports; callers must not render header, cookie, body, or query values.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlparse

from har_harvest import _safe_json as safe_json


class HarFormatError(ValueError):
    """The input is not a recognisable HAR document at all."""


@dataclass(frozen=True)
class CookieRecord:
    name: str
    secure: bool = False
    http_only: bool = False
    same_site: str | None = None
    domain: str | None = None
    path: str | None = None


def _safe_str(value: str) -> str:
    """Drop lone surrogates (from JSON ``\\ud800``-style escapes) to U+FFFD.

    Retained strings are printed and written as UTF-8; a lone surrogate
    would raise UnicodeEncodeError at output time instead of being
    reported as data.
    """
    if not any(0xD800 <= ord(char) <= 0xDFFF for char in value):
        return value
    return "".join(
        char if not 0xD800 <= ord(char) <= 0xDFFF else "\ufffd" for char in value
    )


@dataclass
class ParsedEntry:
    method: str
    scheme: str
    host: str
    path: str
    query_params: list[tuple[str, str]]
    request_headers: list[tuple[str, str]]
    request_cookie_names: list[str]
    body_mime: str | None
    body_text: str | None
    body_param_names: list[tuple[str, str]]
    status: int | None
    response_headers: list[tuple[str, str]]
    response_cookies: list[CookieRecord]
    response_mime: str | None
    started: str | None
    source: str = ""
    url_has_userinfo: bool = False
    url_has_password: bool = False
    fragment_params: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class HarDocument:
    entries: list[ParsedEntry]
    total_entries: int
    skipped_reasons: dict[str, int] = field(default_factory=dict)
    source: str = ""
    filtered: int = 0

    @property
    def skipped(self) -> int:
        return sum(self.skipped_reasons.values())


def header_values(headers: Iterable[tuple[str, str]], name: str) -> list[str]:
    wanted = name.lower()
    return [value for key, value in headers if key.lower() == wanted]


def _as_pairs(raw: object) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if not isinstance(raw, list):
        return pairs
    for item in raw:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name:
            continue
        value = item.get("value")
        pairs.append(
            (_safe_str(name), _safe_str(value) if isinstance(value, str) else "")
        )
    return pairs


def _host_display(parsed: object) -> str | None:
    try:
        hostname = parsed.hostname  # type: ignore[attr-defined]
        port = parsed.port  # type: ignore[attr-defined]
    except ValueError:
        return None
    if not hostname:
        return None
    # A trailing root dot (``api.example.com.``) names the same host.
    host = _safe_str(hostname).lower().rstrip(".")
    if not host:
        return None
    scheme = (parsed.scheme or "").lower()  # type: ignore[attr-defined]
    default_port = {"http": 80, "ws": 80, "https": 443, "wss": 443}.get(scheme)
    display_host = f"[{host}]" if ":" in host else host
    if port is not None and port != default_port:
        return f"{display_host}:{port}"
    return display_host


_COOKIE_SPLIT = re.compile(r",\s*(?=[A-Za-z0-9!#$%&'*+\-.^_`|~]+=[^;,]*)")

# HTTP method token (RFC 9110 token characters), checked after uppercasing.
_METHOD_TOKEN = re.compile(r"[A-Z0-9!#$%&'*+\-.^_`|~]+")


def _decode_segment(segment: str) -> str:
    decoded = unquote(segment)
    out: list[str] = []
    for char in decoded:
        code = ord(char)
        if char == "/":
            out.append("%2F")
        elif 0xD800 <= code <= 0xDFFF:
            out.append("\ufffd")
        elif code < 32 or code == 127 or char in '{}?# \\':
            # Braces would be read as OpenAPI path-template variables and
            # a decoded "?" or "#" would look like URL structure again.
            out.append(f"%{code:02X}")
        else:
            out.append(char)
    return "".join(out)


def _redact_path_matrix_params(path: str) -> str:
    """Drop credential values from ``;name=value`` path matrix parameters.

    A ``;jsessionid=...`` segment rides in the one URL part that is printed
    verbatim, so its value is replaced before the path reaches any output.
    Non-credential matrix parameters are left alone. The import is local:
    findings imports this module for ParsedEntry.
    """
    if ";" not in path:
        return path
    from har_harvest.findings import secret_param_tier

    segments: list[str] = []
    for segment in path.split("/"):
        if ";" not in segment:
            segments.append(segment)
            continue
        pieces = segment.split(";")
        for index in range(1, len(pieces)):
            name, eq, value = pieces[index].partition("=")
            if eq and value and secret_param_tier(name) is not None:
                pieces[index] = f"{name}=redacted"
        segments.append(";".join(pieces))
    return "/".join(segments)


def _decode_path(raw_path: str) -> str:
    """Percent-decode each segment without letting %2F become a separator."""
    if not raw_path:
        return "/"
    decoded = "/".join(_decode_segment(segment) for segment in raw_path.split("/"))
    return _redact_path_matrix_params(decoded)


def split_set_cookie(value: str) -> list[str]:
    """Split a combined Set-Cookie value without breaking Expires dates.

    A comma only starts a new cookie when what follows looks like
    ``name=value``; the comma inside ``Expires=Wed, 21 Oct ...`` does not.
    """
    parts = [part.strip() for part in _COOKIE_SPLIT.split(value) if part.strip()]
    return parts or [value]


_VALID_SAME_SITE = {"strict", "lax", "none"}


def _valid_same_site(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = _safe_str(value).strip()
    # Browsers ignore an unrecognised SameSite value and fall back to the
    # default policy, so an invalid value counts as not set.
    return cleaned if cleaned.lower() in _VALID_SAME_SITE else None


def _as_bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes"}
    if isinstance(value, (int, float)):
        return bool(value)
    return False


def parse_set_cookie(value: str) -> CookieRecord | None:
    segments = value.split(";")
    first = segments[0].strip()
    if "=" not in first:
        return None
    name, _eq, _val = first.partition("=")
    name = _safe_str(name.strip())
    if not name:
        return None
    same_site: str | None = None
    secure = False
    http_only = False
    domain: str | None = None
    path: str | None = None
    for segment in segments[1:]:
        segment = segment.strip()
        if not segment:
            continue
        key, eq, attr_value = segment.partition("=")
        key = key.strip().lower()
        attr_value = attr_value.strip() if eq else ""
        if key == "secure":
            secure = True
        elif key == "httponly":
            http_only = True
        elif key == "samesite":
            same_site = _valid_same_site(attr_value)
        elif key == "domain":
            domain = _safe_str(attr_value) or None
        elif key == "path":
            path = _safe_str(attr_value) or None
    return CookieRecord(
        name=name,
        secure=secure,
        http_only=http_only,
        same_site=same_site,
        domain=domain,
        path=path,
    )


def _response_cookies(response: dict) -> list[CookieRecord]:
    records: list[CookieRecord] = []
    seen: set[str] = set()
    for name, value in _as_pairs(response.get("headers")):
        if name.lower() != "set-cookie":
            continue
        for piece in split_set_cookie(value):
            record = parse_set_cookie(piece)
            if record is not None:
                records.append(record)
                seen.add(record.name.lower())
    raw_cookies = response.get("cookies")
    if isinstance(raw_cookies, list):
        for item in raw_cookies:
            if not isinstance(item, dict):
                continue
            # Exporters vary in key casing (``httpOnly`` vs ``httponly``);
            # a missed key would read as a missing cookie attribute.
            lowered = {
                str(key).lower(): value for key, value in item.items() if isinstance(key, str)
            }
            name = item.get("name")
            if not isinstance(name, str) or not name or name.lower() in seen:
                continue
            seen.add(name.lower())
            domain = lowered.get("domain")
            path_value = lowered.get("path")
            records.append(
                CookieRecord(
                    name=_safe_str(name),
                    secure=_as_bool(lowered.get("secure")),
                    http_only=_as_bool(lowered.get("httponly")),
                    same_site=_valid_same_site(lowered.get("samesite")),
                    domain=_safe_str(domain) if isinstance(domain, str) else None,
                    path=_safe_str(path_value) if isinstance(path_value, str) else None,
                )
            )
    return records


def _request_cookie_names(request: dict, headers: list[tuple[str, str]]) -> list[str]:
    names: list[str] = []
    raw = request.get("cookies")
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and isinstance(item.get("name"), str) and item["name"]:
                names.append(_safe_str(item["name"]))
    for value in header_values(headers, "cookie"):
        for piece in value.split(";"):
            name = piece.split("=", 1)[0].strip()
            if name:
                names.append(_safe_str(name))
    # Preserve order, drop duplicates.
    return list(dict.fromkeys(names))


def parse_entry(raw: object) -> tuple[ParsedEntry | None, str | None]:
    """Return ``(entry, None)`` or ``(None, skip_reason)``.

    A failed entry produces exactly one skip reason; nothing downstream
    ever sees it, so it cannot also generate findings.
    """
    if not isinstance(raw, dict):
        return None, "entry_not_object"
    request = raw.get("request")
    if not isinstance(request, dict):
        return None, "missing_request"
    method_raw = request.get("method")
    if not isinstance(method_raw, str) or not method_raw.strip():
        return None, "missing_method"
    method = method_raw.strip().upper()
    if not _METHOD_TOKEN.fullmatch(method):
        return None, "invalid_method"
    url_raw = request.get("url")
    if not isinstance(url_raw, str) or not url_raw.strip():
        return None, "missing_url"
    try:
        # urlparse raises ValueError itself for a malformed bracketed
        # IPv6 host; that is a skipped entry, not a crash.
        parsed = urlparse(url_raw.strip())
    except ValueError:
        return None, "invalid_url"
    scheme = _safe_str(parsed.scheme or "").lower()
    if not scheme:
        return None, "invalid_url"
    host = _host_display(parsed)
    if host is None:
        return None, "missing_host"
    try:
        url_has_userinfo = bool(parsed.username)
        url_has_password = bool(parsed.password)
    except ValueError:
        url_has_userinfo = False
        url_has_password = False

    path = _decode_path(parsed.path or "/")
    if not path.startswith("/"):
        path = "/" + path

    query_params: list[tuple[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for name, value in parse_qsl(parsed.query, keep_blank_values=True):
        pair = (_safe_str(name), _safe_str(value))
        if pair not in seen_pairs:
            seen_pairs.add(pair)
            query_params.append(pair)
    for name, value in _as_pairs(request.get("queryString")):
        if (name, value) not in seen_pairs:
            seen_pairs.add((name, value))
            query_params.append((name, value))

    # A fragment is never sent to the server, but browser captures can
    # still carry one (the old OAuth implicit flow put tokens there).
    # Only a form-style fragment counts; SPA routes such as
    # ``#/dashboard?tab=1`` are not parameters.
    fragment_params: list[tuple[str, str]] = []
    fragment = parsed.fragment or ""
    if fragment and not fragment.startswith("/") and "=" in fragment:
        seen_fragment: set[tuple[str, str]] = set()
        for name, value in parse_qsl(fragment, keep_blank_values=True):
            pair = (_safe_str(name), _safe_str(value))
            if (
                pair[0]
                and "/" not in pair[0]
                and "?" not in pair[0]
                and pair not in seen_fragment
            ):
                seen_fragment.add(pair)
                fragment_params.append(pair)

    request_headers = _as_pairs(request.get("headers"))

    body_mime: str | None = None
    body_text: str | None = None
    body_param_names: list[tuple[str, str]] = []
    post_data = request.get("postData")
    if isinstance(post_data, dict):
        mime = post_data.get("mimeType")
        body_mime = (
            _safe_str(mime).strip().lower()
            if isinstance(mime, str) and mime.strip()
            else None
        )
        text = post_data.get("text")
        body_text = _safe_str(text) if isinstance(text, str) else None
        for name, value in _as_pairs(post_data.get("params")):
            body_param_names.append((name, value))

    response = raw.get("response")
    if not isinstance(response, dict):
        response = {}
    status: int | None = None
    raw_status = response.get("status")
    if isinstance(raw_status, bool):
        status = None
    elif isinstance(raw_status, int):
        status = raw_status
    elif isinstance(raw_status, str) and raw_status.strip().isdigit():
        status = int(raw_status.strip())
    response_headers = _as_pairs(response.get("headers"))
    response_mime: str | None = None
    content = response.get("content")
    if isinstance(content, dict):
        cmime = content.get("mimeType")
        if isinstance(cmime, str) and cmime.strip():
            # Media-type parameters (``; charset=...``) are not part of
            # the type; normalise them away like the header path below.
            response_mime = cmime.split(";", 1)[0].strip().lower() or None
            response_mime = _safe_str(response_mime) if response_mime else None
    if response_mime is None:
        ctype = header_values(response_headers, "content-type")
        if ctype:
            response_mime = _safe_str(ctype[0].split(";", 1)[0].strip().lower()) or None

    started_raw = raw.get("startedDateTime")
    started = (
        _safe_str(started_raw) if isinstance(started_raw, str) and started_raw else None
    )

    entry = ParsedEntry(
        method=method,
        scheme=scheme,
        host=host,
        path=path,
        query_params=query_params,
        request_headers=request_headers,
        request_cookie_names=_request_cookie_names(request, request_headers),
        body_mime=body_mime,
        body_text=body_text,
        body_param_names=body_param_names,
        status=status,
        response_headers=response_headers,
        response_cookies=_response_cookies(response),
        response_mime=response_mime,
        started=started,
        url_has_userinfo=url_has_userinfo,
        url_has_password=url_has_password,
        fragment_params=fragment_params,
    )
    return entry, None


def _entries_from_document(data: object) -> list[object]:
    if isinstance(data, dict):
        log = data.get("log")
        if isinstance(log, dict) and isinstance(log.get("entries"), list):
            return list(log["entries"])
        if isinstance(data.get("entries"), list):
            return list(data["entries"])
        raise HarFormatError("not a HAR document: no log.entries list found")
    if isinstance(data, list):
        return list(data)
    raise HarFormatError("not a HAR document: top level is not an object")


def parse_har(data: object, source: str = "") -> HarDocument:
    raw_entries = _entries_from_document(data)
    entries: list[ParsedEntry] = []
    skipped: dict[str, int] = {}
    for raw in raw_entries:
        try:
            entry, reason = parse_entry(raw)
        except (ValueError, TypeError, AttributeError, RecursionError):
            # One bad entry must not lose the rest of the capture.
            skipped["entry_error"] = skipped.get("entry_error", 0) + 1
            continue
        if entry is None:
            assert reason is not None
            skipped[reason] = skipped.get(reason, 0) + 1
            continue
        entry.source = source
        entries.append(entry)
    return HarDocument(
        entries=entries,
        total_entries=len(raw_entries),
        skipped_reasons=skipped,
        source=source,
    )


def load_har_file(path: str | Path) -> HarDocument:
    """Load one HAR file. Raises HarFormatError or OSError."""
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HarFormatError(f"invalid encoding (expected UTF-8): {exc}") from exc
    try:
        data = safe_json.loads(text)
    except json.JSONDecodeError as exc:
        raise HarFormatError(f"invalid JSON: {exc}") from exc
    except RecursionError as exc:
        raise HarFormatError("invalid JSON: document nested too deeply") from exc
    return parse_har(data, source=_safe_str(file_path.name))
