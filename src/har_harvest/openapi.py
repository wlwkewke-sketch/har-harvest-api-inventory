"""OpenAPI 3.0 generation from an observed HAR inventory.

The spec is a record of traffic that was actually seen: paths, methods,
parameter names and inferred types, observed status codes, and the auth
schemes observed per operation. No example or actual values are emitted,
and no request or response bodies are copied beyond field names/types
for request bodies.
"""

from __future__ import annotations

import re
from collections import Counter

from har_harvest.findings import is_session_cookie
from har_harvest.inventory import Inventory, Operation

_OPENAPI_METHODS = frozenset(
    {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
)

_MEDIA_TYPE = re.compile(
    r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+/[!#$%&'*+\-.^_`|~0-9A-Za-z]+$"
)


def _media_type(mime: str) -> str | None:
    """Return a bare ``type/subtype`` key, or None for unusable values."""
    base = mime.split(";", 1)[0].strip().lower()
    return base if _MEDIA_TYPE.match(base) else None


def _merge_schemas(first: dict, second: dict) -> dict:
    """Union two object schemas; anything else keeps the first schema."""
    if first.get("type") == "object" and second.get("type") == "object":
        properties = dict(first.get("properties", {}))
        for name, schema in second.get("properties", {}).items():
            properties.setdefault(name, schema)
        merged: dict = {"type": "object"}
        if properties:
            merged["properties"] = {name: properties[name] for name in sorted(properties)}
        required = sorted(
            set(first.get("required", [])) & set(second.get("required", []))
        )
        if required:
            merged["required"] = required
        return merged
    return first


_SEVERITY_NOTE = (
    "Built offline from HAR traffic. Operations, parameters, status "
    "codes, and security requirements reflect observed traffic only; "
    "absence does not prove an endpoint or parameter does not exist. "
    "All example values were deliberately omitted."
)


def _scheme_name_for_api_key(lower_name: str, used: dict[str, str]) -> str:
    if lower_name in used:
        return used[lower_name]
    base = "apiKeyAuth"
    name = base
    counter = 1
    taken = set(used.values())
    while name in taken:
        counter += 1
        name = f"{base}{counter}"
    used[lower_name] = name
    return name


def _path_param_schema(kinds: dict) -> dict:
    seen = set(kinds)
    if seen == {"numeric"}:
        return {"type": "integer"}
    if seen == {"uuid"}:
        return {"type": "string", "format": "uuid"}
    return {"type": "string"}


def _slug(text: str) -> str:
    parts = [p for p in re.split(r"[^A-Za-z0-9]+", text) if p]
    return "".join(p[:1].upper() + p[1:] for p in parts)


def _operation_id(operation: Operation, used: set[str]) -> str:
    segments = [s for s in operation.path.split("/") if s]
    words = [_slug(operation.method.lower())]
    for segment in segments:
        cleaned = segment.strip("{}")
        words.append(_slug(cleaned))
    base = "".join(words) or "Root"
    base = base[0].lower() + base[1:]
    candidate = base
    counter = 2
    while candidate in used:
        candidate = f"{base}{counter}"
        counter += 1
    used.add(candidate)
    return candidate


def build_openapi(inventory: Inventory) -> dict:
    servers_map: dict[str, bool] = {}
    for op in inventory.operations:
        for scheme in op.schemes:
            servers_map[f"{scheme}://{op.host}"] = True
    servers = [{"url": url} for url in sorted(servers_map)]

    schemes: dict[str, dict] = {}
    totals = inventory.auth_totals
    api_key_scheme_names: dict[str, str] = {}
    if totals.get("bearer"):
        schemes["bearerAuth"] = {"type": "http", "scheme": "bearer"}
    if totals.get("basic"):
        schemes["basicAuth"] = {"type": "http", "scheme": "basic"}
    if totals.get("digest"):
        schemes["digestAuth"] = {"type": "http", "scheme": "digest"}
    for auth_type in sorted(totals):
        if auth_type.startswith("authorization-") and auth_type != "authorization-other":
            scheme_word = auth_type.removeprefix("authorization-")
            if re.fullmatch(r"[a-z0-9._-]{1,32}", scheme_word):
                schemes.setdefault(
                    f"{_slug(scheme_word)}Auth",
                    {"type": "http", "scheme": scheme_word},
                )
    for lowered in sorted(inventory.api_key_headers):
        name = _scheme_name_for_api_key(lowered, api_key_scheme_names)
        schemes[name] = {
            "type": "apiKey",
            "in": "header",
            "name": inventory.api_key_headers[lowered],
        }
    cookie_totals: Counter = Counter()
    for op in inventory.operations:
        for cookie_name, count in op.cookie_names.items():
            if is_session_cookie(cookie_name):
                cookie_totals[cookie_name] += count
    cookie_scheme_by_name: dict[str, str] = {}
    if totals.get("cookie"):
        ordered_cookies = sorted(
            cookie_totals, key=lambda n: (-cookie_totals[n], n)
        )
        for index, cookie_name in enumerate(ordered_cookies):
            scheme_name = "cookieAuth" if index == 0 else f"cookieAuth{index + 1}"
            cookie_scheme_by_name[cookie_name] = scheme_name
            schemes[scheme_name] = {
                "type": "apiKey",
                "in": "cookie",
                "name": cookie_name,
            }
        if not ordered_cookies and inventory.cookie_scheme_name:
            schemes["cookieAuth"] = {
                "type": "apiKey",
                "in": "cookie",
                "name": inventory.cookie_scheme_name,
            }

    def security_for(op: Operation) -> list:
        requirements: list = []
        present: set[str] = set()
        if op.auth.get("bearer"):
            requirements.append({"bearerAuth": []})
            present.add("bearerAuth")
        if op.auth.get("basic"):
            requirements.append({"basicAuth": []})
            present.add("basicAuth")
        if op.auth.get("digest"):
            requirements.append({"digestAuth": []})
            present.add("digestAuth")
        for auth_type in sorted(op.auth):
            if auth_type.startswith("authorization-") and auth_type != "authorization-other":
                scheme_word = auth_type.removeprefix("authorization-")
                name = f"{_slug(scheme_word)}Auth"
                if name in schemes and name not in present:
                    requirements.append({name: []})
                    present.add(name)
        if op.auth.get("api-key"):
            candidates = [
                api_key_scheme_names[lowered]
                for lowered in sorted(op.api_key_header_lowers)
                if lowered in api_key_scheme_names
            ] or sorted(api_key_scheme_names.values())
            for name in candidates:
                if name not in present:
                    requirements.append({name: []})
                    present.add(name)
                    break
        if op.auth.get("cookie"):
            session_names = [
                name for name in op.cookie_names if is_session_cookie(name)
            ]
            cookie_scheme: str | None = None
            if session_names:
                primary = sorted(
                    session_names, key=lambda n: (-op.cookie_names[n], n)
                )[0]
                cookie_scheme = cookie_scheme_by_name.get(primary)
            if cookie_scheme is None and "cookieAuth" in schemes:
                cookie_scheme = "cookieAuth"
            if cookie_scheme is not None and cookie_scheme not in present:
                requirements.append({cookie_scheme: []})
                present.add(cookie_scheme)
        if not requirements:
            return []
        if op.auth.get("none"):
            requirements.append({})
        return requirements

    paths: dict[str, dict] = {}
    used_operation_ids: set[str] = set()
    merged_notes: dict[tuple[str, str], list[str]] = {}

    for op in inventory.operations:
        method_key = op.method.lower()
        if method_key not in _OPENAPI_METHODS:
            # OpenAPI path items only define the standard methods; other
            # observed methods stay in the inventory, not in the spec.
            continue
        path_item = paths.setdefault(op.path, {})
        parameters: list[dict] = []
        for param_name in sorted(op.path_params):
            parameters.append(
                {
                    "name": param_name,
                    "in": "path",
                    "required": True,
                    "schema": _path_param_schema(op.path_params[param_name]),
                }
            )
        op_dict = op.to_dict()
        for param in op_dict["query_parameters"]:
            entry: dict = {
                "name": param["name"],
                "in": "query",
                "required": bool(param["required"]),
                "schema": {"type": param["type"]},
            }
            if "format" in param:
                entry["schema"]["format"] = param["format"]
            parameters.append(entry)
        for param in op_dict["header_parameters"]:
            entry = {
                "name": param["name"],
                "in": "header",
                "required": bool(param["required"]),
                "schema": {"type": param["type"]},
            }
            if "format" in param:
                entry["schema"]["format"] = param["format"]
            parameters.append(entry)

        # Every ``{var}`` in the path key must have a matching path
        # parameter definition (and vice versa) or the spec is invalid.
        template_vars = re.findall(r"\{([^}]+)\}", op.path)
        defined_path_params = {
            param["name"] for param in parameters if param["in"] == "path"
        }
        parameters = [
            param
            for param in parameters
            if param["in"] != "path" or param["name"] in template_vars
        ]
        for var in template_vars:
            if var not in defined_path_params:
                parameters.append(
                    {
                        "name": var,
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                )

        auth_text = ", ".join(
            f"{name} x{count}" for name, count in sorted(op_dict["auth"].items())
        )
        description_lines = [
            f"Observed {op.count} time(s) on {op.host}.",
            f"Auth observed: {auth_text}." if auth_text else "No auth observed.",
        ]
        if op.auth.get("url-token"):
            description_lines.append(
                "Credentials were also observed in the URL query string; "
                "see the har-harvest findings for detail."
            )

        responses: dict[str, dict] = {}
        for code in sorted(op.statuses):
            if not 100 <= code <= 599:
                continue
            responses[str(code)] = {
                "description": f"Observed {op.statuses[code]} time(s)."
            }
        if not responses:
            responses["default"] = {
                "description": "No response status was recorded in the capture."
            }

        operation_obj: dict = {
            "operationId": _operation_id(op, used_operation_ids),
            "summary": f"{op.method} {op.path}",
            "description": " ".join(description_lines),
            "parameters": parameters,
            "responses": responses,
            "security": security_for(op),
        }
        response_mimes = sorted(
            {
                cleaned
                for mime in op.response_content_types
                if (cleaned := _media_type(mime)) is not None
            }
        )
        if response_mimes:
            for code in responses:
                if code == "default":
                    continue
                responses[code]["content"] = {mime: {} for mime in response_mimes}

        if op.body_by_mime:
            content: dict[str, dict] = {}
            for mime in sorted(op.body_by_mime):
                cleaned_mime = _media_type(mime)
                if cleaned_mime is None:
                    continue
                schema = op.body_by_mime[mime].to_schema()
                content[cleaned_mime] = {"schema": schema} if schema else {}
            if content:
                operation_obj["requestBody"] = {
                    "required": op.body_observations >= op.count and op.count > 0,
                    "content": content,
                }

        if method_key in path_item:
            # Same path+method on another host: OpenAPI keys paths globally,
            # so merge conservatively and note the collision.
            existing = path_item[method_key]
            existing_params = {
                (p["name"], p["in"]): p for p in existing.get("parameters", [])
            }
            for param in parameters:
                key = (param["name"], param["in"])
                if key not in existing_params:
                    existing_params[key] = param
                elif existing_params[key].get("schema") != param.get("schema"):
                    # Conflicting observed types: widen to string rather
                    # than silently keeping the first host's type.
                    widened = dict(existing_params[key])
                    widened["schema"] = {"type": "string"}
                    existing_params[key] = widened
            existing["parameters"] = sorted(
                existing_params.values(), key=lambda p: (p["in"], p["name"])
            )
            for code, response in responses.items():
                existing.setdefault("responses", {})
                if code in existing["responses"]:
                    existing["responses"][code]["description"] += (
                        f" Also observed on {op.host}."
                    )
                    merged_content = dict(
                        existing["responses"][code].get("content", {})
                    )
                    for mime, media in response.get("content", {}).items():
                        merged_content.setdefault(mime, media)
                    if merged_content:
                        existing["responses"][code]["content"] = merged_content
                else:
                    existing["responses"][code] = response
            if "requestBody" in operation_obj:
                if "requestBody" not in existing:
                    existing["requestBody"] = operation_obj["requestBody"]
                else:
                    merged_body = dict(
                        existing["requestBody"].get("content", {})
                    )
                    for mime, media in operation_obj["requestBody"].get(
                        "content", {}
                    ).items():
                        if mime not in merged_body:
                            merged_body[mime] = media
                        else:
                            first_schema = merged_body[mime].get("schema")
                            second_schema = media.get("schema")
                            if first_schema and second_schema:
                                merged_body[mime] = {
                                    "schema": _merge_schemas(
                                        first_schema, second_schema
                                    )
                                }
                    existing["requestBody"] = {
                        "required": bool(existing["requestBody"].get("required"))
                        and bool(operation_obj["requestBody"].get("required")),
                        "content": merged_body,
                    }
            existing_security = existing.get("security", [])
            for requirement in operation_obj["security"]:
                if requirement not in existing_security:
                    existing_security.append(requirement)
            existing["security"] = existing_security
            merged_notes.setdefault((op.path, method_key), []).append(op.host)
            existing["description"] += (
                f" Also observed on {op.host} (merged: OpenAPI paths are global)."
            )
        else:
            path_item[method_key] = operation_obj

    spec: dict = {
        "openapi": "3.0.3",
        "info": {
            "title": "HAR-derived API inventory",
            "version": "0.0.0-observed",
            "description": _SEVERITY_NOTE,
        },
        "servers": servers,
        "paths": {path: paths[path] for path in sorted(paths)},
    }
    if schemes:
        spec["components"] = {"securitySchemes": schemes}
    return spec
