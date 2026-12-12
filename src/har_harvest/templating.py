"""Concrete path -> templated path clustering.

Shape-based first: numeric, UUID, long-hex, and those shapes with a file
extension become parameters in any position. A second pass templates
slug-like segments only when at least three distinct values appear in the
same structural slot, which keeps one-off words (and literals such as
``me``) intact. Slugs template in the final segment, or in a middle
segment flanked by literal segments on the same host's paths.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_UUID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_NUMERIC = re.compile(r"^\d+$")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_NUMERIC_EXT = re.compile(r"^(\d+)((?:\.[A-Za-z][A-Za-z0-9]{0,9})+)$")
_UUID_EXT = re.compile(
    r"^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
    r"(\.[A-Za-z][A-Za-z0-9]{0,9})$"
)
_HEX_EXT = re.compile(r"^([0-9a-fA-F]{16,})(\.[A-Za-z][A-Za-z0-9]{0,9})$")
_VERSION_SEGMENT = re.compile(r"^v\d+$", re.IGNORECASE)

# Literal segments that commonly sit next to real IDs and must stay literal
# even if several of them show up in the same slot.
RESERVED_SEGMENTS = frozenset(
    {
        "admin",
        "current",
        "create",
        "edit",
        "latest",
        "login",
        "logout",
        "me",
        "new",
        "profile",
        "search",
        "settings",
        "trending",
    }
)


@dataclass(frozen=True)
class ParamInfo:
    name: str
    kind: str  # numeric | uuid | hex | slug


@dataclass
class TemplatedPath:
    template: str
    params: tuple[ParamInfo, ...]


def split_path(path: str) -> list[str]:
    """Split a URL path into segments, collapsing empty pieces."""
    return [segment for segment in path.split("/") if segment != ""]


def _shape_kind(segment: str) -> tuple[str, str] | None:
    """Return (kind, suffix) if the segment shape looks like an identifier."""
    match = _UUID_EXT.match(segment)
    if match:
        return "uuid", match.group(2)
    match = _NUMERIC_EXT.match(segment)
    if match:
        return "numeric", match.group(2)
    match = _HEX_EXT.match(segment)
    if match and any(c.isdigit() for c in match.group(1)):
        return "hex", match.group(2)
    if _UUID.match(segment):
        return "uuid", ""
    if _NUMERIC.match(segment):
        return "numeric", ""
    if len(segment) >= 16 and _HEX.match(segment) and any(c.isdigit() for c in segment):
        return "hex", ""
    return None


_IRREGULAR_SINGULAR = {"news": "news", "series": "series"}


def _singular(word: str) -> str:
    lowered = word.lower()
    if lowered in _IRREGULAR_SINGULAR:
        return _IRREGULAR_SINGULAR[lowered]
    if lowered.endswith("ies") and len(lowered) > 3:
        return lowered[:-3] + "y"
    if lowered.endswith(("ses", "xes", "zes", "ches", "shes")):
        return lowered[:-2]
    if lowered.endswith("s") and not lowered.endswith(("ss", "us", "is")) and len(lowered) > 3:
        return lowered[:-1]
    return lowered


def _param_name(previous: str | None, used: set[str]) -> str:
    base = ""
    if previous and not _VERSION_SEGMENT.match(previous):
        cleaned = re.sub(r"[^A-Za-z0-9]+", " ", previous).strip()
        pieces = [piece.lower() for piece in cleaned.split(" ") if piece]
        if pieces:
            # The head noun is the last piece: user-profiles -> userProfile.
            pieces[-1] = _singular(pieces[-1])
            base = pieces[0] + "".join(part.capitalize() for part in pieces[1:])
            base = re.sub(r"[^A-Za-z0-9]", "", base)
    candidate = f"{base}Id" if base and base != "id" else "id"
    if candidate[0].isdigit():
        candidate = "id"
    name = candidate
    counter = 2
    while name in used:
        name = f"{candidate}{counter}"
        counter += 1
    used.add(name)
    return name


def _render(
    segments: list[str],
    param_positions: dict[int, tuple[str, str]],
) -> TemplatedPath:
    used: set[str] = set()
    rendered: list[str] = []
    params: list[ParamInfo] = []
    for index, segment in enumerate(segments):
        hit = param_positions.get(index)
        if hit is None:
            rendered.append(segment)
            continue
        kind, suffix = hit
        previous = segments[index - 1] if index > 0 and (index - 1) not in param_positions else None
        name = _param_name(previous, used)
        params.append(ParamInfo(name=name, kind=kind))
        rendered.append("{" + name + "}" + suffix)
    template = "/" + "/".join(rendered) if rendered else "/"
    return TemplatedPath(template=template, params=tuple(params))


def templatize_paths(concrete_paths: list[str]) -> dict[str, TemplatedPath]:
    """Map every distinct concrete path to its templated form."""
    distinct = list(dict.fromkeys(concrete_paths))
    split_map = {path: split_path(path) for path in distinct}

    # Pass 1: shape-based parameters.
    shape_params: dict[str, dict[int, tuple[str, str]]] = {}
    for path in distinct:
        positions: dict[int, tuple[str, str]] = {}
        for index, segment in enumerate(split_map[path]):
            hit = _shape_kind(segment)
            if hit is not None:
                positions[index] = hit
        shape_params[path] = positions

    def pattern(segments: list[str], positions: dict[int, tuple[str, str]], skip: int) -> tuple:
        return tuple(
            "PARAM" if (index in positions or index == skip) else segment
            for index, segment in enumerate(segments)
        )

    # Pass 2: slug slots with at least three distinct literal values.
    # The final segment always qualifies. A middle segment qualifies
    # only when both neighbours are literal segments in that path:
    # without that guard, cardinality alone would merge collection
    # names such as /v1/users/{id}/profile, /v1/items/{id}/profile and
    # /v1/files/{id}/profile into one bucket, because the collection
    # slot sits next to a shape parameter. Short middle values (the
    # ``en``/``fr``/``de`` shape of a locale slot) never template.
    slug_positions: dict[str, dict[int, tuple[str, str]]] = {
        path: {} for path in distinct
    }
    max_len = max((len(s) for s in split_map.values()), default=0)
    for slot in range(max_len):
        groups: dict[tuple, set[str]] = {}
        witnesses: dict[tuple, list[str]] = {}
        for path in distinct:
            segments = split_map[path]
            if slot >= len(segments):
                continue
            is_final = slot == len(segments) - 1
            if not is_final:
                if slot == 0:
                    continue
                if slot - 1 in shape_params[path] or slot + 1 in shape_params[path]:
                    continue
            groups.setdefault(pattern(segments, shape_params[path], slot), set()).add(
                segments[slot]
            )
            witnesses.setdefault(pattern(segments, shape_params[path], slot), []).append(path)
        for key, values in groups.items():
            if len(values) < 3:
                continue
            # Every witness in a group has the same segment count as the
            # pattern key, so the slot is final exactly when it is last.
            is_final_slot = slot == len(key) - 1
            if any(
                value.lower() in RESERVED_SEGMENTS
                or _VERSION_SEGMENT.match(value)
                or "." in value
                or _shape_kind(value) is not None
                or (not is_final_slot and len(value) < 3)
                for value in values
            ):
                continue
            for path in witnesses[key]:
                if slot not in shape_params[path]:
                    slug_positions[path][slot] = ("slug", "")

    result: dict[str, TemplatedPath] = {}
    for path in distinct:
        merged = dict(shape_params[path])
        merged.update(slug_positions[path])
        result[path] = _render(split_map[path], merged)
    return result


def template_one(path: str) -> str:
    """Template a single path with shape rules only (no cross-path slugs)."""
    return templatize_paths([path])[path].template
