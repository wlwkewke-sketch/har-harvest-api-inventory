"""Build a deduplicated operation inventory from parsed HAR entries.

Aggregation is by (host, method, templated path). Only names, types, and
counts are retained from parameters and bodies; values influence type
inference and then are discarded.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import parse_qsl

from har_harvest import _safe_json as safe_json
from har_harvest.findings import FindingAccumulator, is_session_cookie, secret_param_tier
from har_harvest.har import HarDocument, ParsedEntry, _safe_str, header_values
from har_harvest.templating import TemplatedPath, templatize_paths

MAX_BODY_PARSE_CHARS = 2_000_000

_UUID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_INT = re.compile(r"^-?\d+$")
_FLOAT = re.compile(r"^-?(\d+\.\d*|\.\d+|\d+)([eE][+-]?\d+)?$")
_API_KEY_HEADERS = {"x-api-key", "api-key", "apikey", "x-apikey", "x-auth-token"}


def infer_string_shape(value: str) -> tuple[str, str | None]:
    """Infer a JSON-schema-ish type for a string value, without keeping it."""
    lowered = value.lower()
    if lowered in {"true", "false"}:
        return "boolean", None
    if _INT.match(value):
        return "integer", None
    if _FLOAT.match(value) and ("." in value or "e" in lowered):
        return "number", None
    if _UUID.match(value):
        return "string", "uuid"
    return "string", None


def _value_type(value: object) -> tuple[str, str | None]:
    if isinstance(value, bool):
        return "boolean", None
    if isinstance(value, int):
        return "integer", None
    if isinstance(value, float):
        return "number", None
    if isinstance(value, str):
        return infer_string_shape(value)
    if isinstance(value, list):
        return "array", None
    if isinstance(value, dict):
        return "object", None
    return "string", None


@dataclass
class TypeAgg:
    types: Counter = field(default_factory=Counter)
    string_formats: Counter = field(default_factory=Counter)
    fields: dict[str, TypeAgg] = field(default_factory=dict)
    field_counts: Counter = field(default_factory=Counter)
    objects_seen: int = 0
    items: TypeAgg | None = None

    def observe(self, value: object, depth: int = 0) -> None:
        type_name, fmt = _value_type(value)
        self.types[type_name] += 1
        if fmt:
            self.string_formats[fmt] += 1
        if depth >= 4:
            return
        if isinstance(value, dict):
            self.objects_seen += 1
            for key, item in value.items():
                if not isinstance(key, str):
                    continue
                # A JSON escape can put a lone surrogate in a field name;
                # retained schema keys must stay encodable as UTF-8.
                safe_key = _safe_str(key)
                self.field_counts[safe_key] += 1
                child = self.fields.setdefault(safe_key, TypeAgg())
                child.observe(item, depth + 1)
        elif isinstance(value, list):
            if self.items is None:
                self.items = TypeAgg()
            for item in value:
                self.items.observe(item, depth + 1)

    def to_schema(self) -> dict:
        types = set(self.types)
        if not types:
            return {}
        if "object" in types and types == {"object"}:
            schema: dict = {"type": "object"}
            if self.fields:
                schema["properties"] = {
                    name: self.fields[name].to_schema() for name in sorted(self.fields)
                }
                required = sorted(
                    name
                    for name, count in self.field_counts.items()
                    if self.objects_seen and count == self.objects_seen
                )
                if required:
                    schema["required"] = required
            return schema
        if types == {"array"}:
            schema = {"type": "array"}
            if self.items is not None and self.items.types:
                schema["items"] = self.items.to_schema()
            return schema
        if types <= {"integer", "number"}:
            return {"type": "number" if "number" in types else "integer"}
        if types == {"string"}:
            schema = {"type": "string"}
            if self.string_formats and set(self.string_formats) == {"uuid"}:
                schema["format"] = "uuid"
            return schema
        if len(types) == 1:
            return {"type": next(iter(types))}
        return {}


@dataclass
class ParamAgg:
    entries_seen: int = 0
    types: Counter = field(default_factory=Counter)
    formats: Counter = field(default_factory=Counter)

    def observe_values(self, values: list[str]) -> None:
        self.entries_seen += 1
        seen_types: set[tuple[str, str | None]] = set()
        for value in values:
            shape = infer_string_shape(value)
            if shape not in seen_types:
                seen_types.add(shape)
                self.types[shape[0]] += 1
                if shape[1]:
                    self.formats[shape[1]] += 1

    def summary(self, required: bool) -> dict:
        chosen = "string"
        if self.types:
            top = max(self.types.values())
            winners = sorted(t for t, c in self.types.items() if c == top)
            if len(winners) == 1:
                chosen = winners[0]
        result: dict = {"type": chosen, "required": required}
        if chosen == "string" and self.formats and set(self.formats) == {"uuid"}:
            result["format"] = "uuid"
        return result


@dataclass
class AuthInfo:
    types: list[str] = field(default_factory=list)
    api_key_headers: list[tuple[str, str]] = field(default_factory=list)
    has_authorization: bool = False
    has_cookie: bool = False

    @property
    def has_any(self) -> bool:
        return bool(self.types)


def classify_auth(entry: ParsedEntry) -> AuthInfo:
    info = AuthInfo()
    auth_values = [
        value for value in header_values(entry.request_headers, "authorization") if value.strip()
    ]
    if auth_values:
        info.has_authorization = True
        parts = auth_values[0].strip().split(None, 1)
        scheme_word = parts[0] if parts else ""
        lowered = scheme_word.lower()
        known = {
            "negotiate", "ntlm", "token", "apikey", "api-key", "hmac",
            "mac", "hoba", "mutual", "scram-sha-1", "scram-sha-256",
        }
        if lowered == "bearer":
            info.types.append("bearer")
        elif lowered == "basic":
            info.types.append("basic")
        elif lowered == "digest":
            info.types.append("digest")
        elif lowered in known:
            info.types.append(f"authorization-{lowered}")
        elif len(parts) > 1 and re.fullmatch(r"[A-Za-z0-9._-]{1,32}", scheme_word):
            # With credentials after it, the first word is the scheme by
            # the Authorization grammar. A single unknown word is more
            # likely a bare credential than a scheme name, and copying
            # it into the auth type would leak it into every output.
            info.types.append(f"authorization-{lowered}")
        else:
            info.types.append("authorization-other")
    seen_api_keys: set[str] = set()
    for name, value in entry.request_headers:
        lowered = name.lower()
        if not value.strip():
            continue
        if lowered in _API_KEY_HEADERS and lowered not in seen_api_keys:
            seen_api_keys.add(lowered)
            info.types.append("api-key")
            info.api_key_headers.append((lowered, name))
    if entry.request_cookie_names:
        info.has_cookie = True
        info.types.append("cookie")
    if any(
        secret_param_tier(name) is not None and value != ""
        for name, value in [*entry.query_params, *entry.fragment_params]
    ):
        info.types.append("url-token")
    if entry.url_has_userinfo:
        info.types.append("url-userinfo")
    return info


@dataclass
class Operation:
    method: str
    host: str
    path: str
    count: int = 0
    schemes: Counter = field(default_factory=Counter)
    concrete_paths: set[str] = field(default_factory=set)
    statuses: Counter = field(default_factory=Counter)
    request_content_types: Counter = field(default_factory=Counter)
    response_content_types: Counter = field(default_factory=Counter)
    auth: Counter = field(default_factory=Counter)
    query_params: dict[str, ParamAgg] = field(default_factory=dict)
    header_params: dict[str, ParamAgg] = field(default_factory=dict)
    header_param_display: dict[str, str] = field(default_factory=dict)
    path_params: dict[str, Counter] = field(default_factory=dict)
    cookie_names: Counter = field(default_factory=Counter)
    api_key_header_lowers: set[str] = field(default_factory=set)
    first_seen: str | None = None
    last_seen: str | None = None
    first_sort_key: float | None = None
    last_sort_key: float | None = None
    sources: Counter = field(default_factory=Counter)
    body_observations: int = 0
    body_by_mime: dict[str, TypeAgg] = field(default_factory=dict)
    body_kinds: Counter = field(default_factory=Counter)

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.method, self.host, self.path)

    def to_dict(self) -> dict:
        query = []
        for name in sorted(self.query_params, key=str.lower):
            agg = self.query_params[name]
            summary = agg.summary(required=agg.entries_seen == self.count)
            query.append(
                {
                    "name": name,
                    "count": agg.entries_seen,
                    "required": summary["required"],
                    "type": summary["type"],
                    **({"format": summary["format"]} if "format" in summary else {}),
                }
            )
        headers = []
        threshold = (self.count + 1) // 2 if self.count > 1 else 1
        for lowered in sorted(self.header_params):
            agg = self.header_params[lowered]
            if agg.entries_seen < threshold:
                continue
            summary = agg.summary(required=agg.entries_seen == self.count)
            headers.append(
                {
                    "name": self.header_param_display.get(lowered, lowered),
                    "count": agg.entries_seen,
                    "required": summary["required"],
                    "type": summary["type"],
                    **({"format": summary["format"]} if "format" in summary else {}),
                }
            )
        return {
            "method": self.method,
            "host": self.host,
            "path": self.path,
            "schemes": sorted(self.schemes),
            "count": self.count,
            "concrete_paths": len(self.concrete_paths),
            "status_codes": {
                str(code): self.statuses[code] for code in sorted(self.statuses)
            },
            "auth": dict(sorted(self.auth.items())),
            "query_parameters": query,
            "header_parameters": headers,
            "request_content_types": dict(sorted(self.request_content_types.items())),
            "response_content_types": dict(sorted(self.response_content_types.items())),
            "cookies_present": dict(sorted(self.cookie_names.items())),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "sources": dict(sorted(self.sources.items())),
        }


@dataclass
class Inventory:
    operations: list[Operation]
    findings: list
    totals: dict
    hosts: list[dict]
    skipped_reasons: dict[str, int]
    api_key_headers: dict[str, str]
    cookie_scheme_name: str | None
    auth_totals: Counter

    def operation_dicts(self) -> list[dict]:
        return [op.to_dict() for op in self.operations]

    def keys(self) -> set[tuple[str, str, str]]:
        return {(op.method, op.host, op.path) for op in self.operations}


def _started_sort_key(value: str) -> float | None:
    """Epoch seconds for an ISO-8601 timestamp, or None if unparseable.

    Comparing the raw strings orders ``12:00+02:00`` after ``10:30Z``
    even though the +02:00 instant is earlier, so order by instant.
    """
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def _normalize_mime(mime: str | None) -> str | None:
    if not mime:
        return None
    base = mime.split(";", 1)[0].strip().lower()
    if base in {"application/json", "text/json"} or base.endswith("+json"):
        return "application/json"
    return base or None


def _observe_body(op: Operation, entry: ParsedEntry) -> None:
    mime = _normalize_mime(entry.body_mime)
    has_body = bool(entry.body_text) or bool(entry.body_param_names)
    if mime is None and not has_body:
        return
    if mime is not None:
        op.request_content_types[mime] += 1
    if not has_body:
        return
    op.body_observations += 1
    text = entry.body_text or ""
    if len(text) > MAX_BODY_PARSE_CHARS:
        op.body_kinds["too_large_to_parse"] += 1
        return
    agg = op.body_by_mime.setdefault(mime or "application/octet-stream", TypeAgg())

    if mime == "application/json" and text.strip():
        try:
            parsed = safe_json.loads(text)
        except (json.JSONDecodeError, RecursionError):
            op.body_kinds["unparseable"] += 1
            return
        op.body_kinds["json"] += 1
        agg.observe(parsed)
        return

    form_pairs: list[tuple[str, str]] = list(entry.body_param_names)
    if mime == "application/x-www-form-urlencoded" and text:
        form_pairs.extend(parse_qsl(text, keep_blank_values=True))
    if form_pairs:
        op.body_kinds["form"] += 1
        agg.types["object"] += 1
        agg.objects_seen += 1
        seen_names: set[str] = set()
        for name, value in form_pairs:
            name = _safe_str(name)
            if name in seen_names:
                continue
            seen_names.add(name)
            agg.field_counts[name] += 1
            child = agg.fields.setdefault(name, TypeAgg())
            child.observe(value)
        return

    op.body_kinds["other"] += 1
    agg.types["string"] += 1


def build_inventory(
    documents: list[HarDocument],
    shared_template_documents: list[HarDocument] | None = None,
) -> Inventory:
    entries: list[ParsedEntry] = []
    skipped: Counter = Counter()
    total_entries = 0
    for document in documents:
        entries.extend(document.entries)
        skipped.update(document.skipped_reasons)
        total_entries += document.total_entries + document.filtered

    # Template per host: slug cardinality pooled across hosts would
    # rename a fixed page on one host just because other hosts use the
    # same prefix with varying final segments.
    templates: dict[tuple[str, str], TemplatedPath] = {}
    paths_by_host: dict[str, list[str]] = {}
    for entry in entries:
        paths_by_host.setdefault(entry.host, []).append(entry.path)
    if shared_template_documents:
        # A compare run pools both captures for slug cardinality, so a
        # slot crossing the three-value threshold between baseline and
        # retest does not rename the operation in the diff.
        for document in shared_template_documents:
            for entry in document.entries:
                paths_by_host.setdefault(entry.host, []).append(entry.path)
    for host_name, host_paths in paths_by_host.items():
        for concrete, templated_path in templatize_paths(host_paths).items():
            templates[(host_name, concrete)] = templated_path

    operations: dict[tuple[str, str, str], Operation] = {}
    accumulator = FindingAccumulator()
    api_key_headers: dict[str, str] = {}
    cookie_name_totals: Counter = Counter()
    auth_totals: Counter = Counter()
    host_counts: Counter = Counter()
    host_schemes: dict[str, Counter] = {}

    for entry in entries:
        templated = templates[(entry.host, entry.path)]
        key = (entry.method, entry.host, templated.template)
        op = operations.get(key)
        if op is None:
            op = Operation(method=entry.method, host=entry.host, path=templated.template)
            operations[key] = op
        op.count += 1
        op.schemes[entry.scheme] += 1
        op.concrete_paths.add(entry.path)
        if entry.status is not None:
            op.statuses[entry.status] += 1
        if entry.response_mime:
            op.response_content_types[entry.response_mime] += 1
        if entry.source:
            op.sources[entry.source] += 1
        if entry.started:
            sort_key = _started_sort_key(entry.started)
            if sort_key is not None:
                if op.first_sort_key is None or sort_key < op.first_sort_key:
                    op.first_seen = entry.started
                    op.first_sort_key = sort_key
                if op.last_sort_key is None or sort_key > op.last_sort_key:
                    op.last_seen = entry.started
                    op.last_sort_key = sort_key
            elif op.first_sort_key is None:
                # No parseable timestamp seen yet: keep string order.
                if op.first_seen is None or entry.started < op.first_seen:
                    op.first_seen = entry.started
                if op.last_seen is None or entry.started > op.last_seen:
                    op.last_seen = entry.started
        for param in templated.params:
            kinds = op.path_params.setdefault(param.name, Counter())
            kinds[param.kind] += 1

        host_counts[entry.host] += 1
        host_schemes.setdefault(entry.host, Counter())[entry.scheme] += 1

        auth = classify_auth(entry)
        if auth.has_any:
            for auth_type in sorted(set(auth.types)):
                op.auth[auth_type] += 1
                auth_totals[auth_type] += 1
        else:
            op.auth["none"] += 1
            auth_totals["none"] += 1
        for lowered, display in auth.api_key_headers:
            api_key_headers.setdefault(lowered, display)
            op.api_key_header_lowers.add(lowered)

        for cookie_name in entry.request_cookie_names:
            op.cookie_names[cookie_name] += 1
            cookie_name_totals[cookie_name] += 1

        # Per-entry parameter aggregation (dedupe identical pairs already
        # handled at parse time; aggregate values per name once per entry).
        by_name: dict[str, list[str]] = {}
        for name, value in entry.query_params:
            by_name.setdefault(name, []).append(value)
        for name, values in by_name.items():
            agg = op.query_params.setdefault(name, ParamAgg())
            agg.observe_values(values)

        header_by_name: dict[str, list[str]] = {}
        for name, value in entry.request_headers:
            lowered = name.lower()
            if lowered.startswith("x-") and lowered not in _API_KEY_HEADERS:
                header_by_name.setdefault(lowered, []).append(value)
                op.header_param_display.setdefault(lowered, name)
        for lowered, values in header_by_name.items():
            agg = op.header_params.setdefault(lowered, ParamAgg())
            agg.observe_values(values)

        _observe_body(op, entry)

        accumulator.observe(
            entry,
            key,
            # Any credential carriage counts, not only an Authorization
            # header: a token in the URL over http:// is still plaintext
            # credential exposure.
            has_auth=auth.has_authorization
            or any(auth_type != "cookie" for auth_type in auth.types),
            has_cookie=auth.has_cookie,
        )

    ordered = sorted(operations.values(), key=lambda o: (o.host, o.path, o.method))
    operation_dicts = [op.to_dict() for op in ordered]
    findings = accumulator.findings(operation_dicts)

    session_cookies = [name for name in cookie_name_totals if is_session_cookie(name)]
    pool = session_cookies or list(cookie_name_totals)
    cookie_scheme_name = (
        max(pool, key=lambda n: cookie_name_totals[n]) if pool else None
    )

    hosts = [
        {
            "host": host,
            "count": host_counts[host],
            "schemes": sorted(host_schemes.get(host, {})),
        }
        for host in sorted(host_counts, key=lambda h: (-host_counts[h], h))
    ]
    totals = {
        "entries": total_entries,
        "parsed": len(entries),
        "skipped": sum(skipped.values()),
        "filtered": sum(document.filtered for document in documents),
        "operations": len(ordered),
        "hosts": len(host_counts),
        "findings": len(findings),
    }
    return Inventory(
        operations=ordered,
        findings=findings,
        totals=totals,
        hosts=hosts,
        skipped_reasons=dict(sorted(skipped.items())),
        api_key_headers=api_key_headers,
        cookie_scheme_name=cookie_scheme_name,
        auth_totals=auth_totals,
    )
