"""Structured data: what a page describes about itself for search engines, as schema.org JSON-LD."""

from __future__ import annotations

import json
import re

BLOCK = re.compile(r"<script\b[^>]*\btype\s*=\s*[\"']?application/ld\+json[\"']?[^>]*>(.*?)</script>", re.S | re.I)


def _nested(data: object) -> list[dict]:
    if isinstance(data, list):
        return [thing for item in data for thing in _nested(item)]
    if not isinstance(data, dict):
        return []
    return [data] + _nested(data.get("@graph"))


def things(page: str) -> list[dict]:
    """Every thing a page's structured data describes, however it is nested; a block that is not JSON is skipped."""
    found: list[dict] = []
    for block in BLOCK.findall(page):
        try:
            found += _nested(json.loads(block.strip()))
        except ValueError:
            continue
    return found


def kinds(thing: dict) -> set[str]:
    """The schema.org types of a thing, without their address: {"Product"}."""
    kind = thing.get("@type")
    return {str(k).rpartition("/")[2] for k in (kind if isinstance(kind, list) else [kind]) if k}


def named(value: object) -> str:
    """A name given as text, or as a thing with a name."""
    if isinstance(value, dict):
        value = value.get("name")
    if isinstance(value, list):
        value = next(iter(value), "")
    return str(value or "").strip() if isinstance(value, (str, int, float)) else ""


def texts(value: object) -> list[str]:
    """The texts of a value given as one text or a list of them."""
    return [item.strip() for item in (value if isinstance(value, list) else [value]) if isinstance(item, str) and item.strip()]
