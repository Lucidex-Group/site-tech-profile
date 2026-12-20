"""Matches collected evidence against the fingerprint set.

The fingerprint format is Wappalyzer's: each technology lists patterns per kind of evidence.
A pattern is a regular expression, matched without regard to case, that may carry tags after
a "\\;" separator: "confidence:50" and "version:\\1".
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .evidence import Site

TAG_SEPARATOR = "\\;"
SNIPPET_LENGTH = 140
NAMED_GROUP = re.compile(r"\(\?<(?![=!])")
BACK_REFERENCE = re.compile(r"\\\d")


@dataclass(frozen=True)
class Pattern:
    regex: re.Pattern
    confidence: int
    version: str
    source: str

    def search(self, value: str) -> re.Match | None:
        return self.regex.search(value)


@dataclass(frozen=True)
class Hit:
    kind: str  # the kind of evidence, such as "scriptSrc" or "dns"
    detail: str  # what matched, in words a person can check
    page: str  # the page it was seen on, or "" for site-wide evidence
    confidence: int
    version: str
    pattern: str


@dataclass
class Detection:
    name: str
    categories: list[str]
    confidence: int
    version: str
    website: str
    description: str
    hits: list[Hit] = field(default_factory=list)
    implied_by: list[str] = field(default_factory=list)


def as_list(value) -> list:
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


def parse_pattern(raw: str) -> Pattern | None:
    """Compile one pattern. Returns None when the expression cannot be compiled."""
    parts = str(raw).split(TAG_SEPARATOR)
    confidence, version = 100, ""
    for tag in parts[1:]:
        key, _, value = tag.partition(":")
        if key == "confidence":
            try:
                confidence = max(0, min(100, int(value)))
            except ValueError:
                pass
        elif key == "version":
            version = value
    try:
        regex = re.compile(NAMED_GROUP.sub("(?P<", parts[0]), re.IGNORECASE)
    except (re.error, RecursionError, OverflowError):
        return None
    return Pattern(regex, confidence, version, str(raw))


def resolve_version(template: str, match: re.Match) -> str:
    """Fill a version template such as "\\1" or "\\1?4:5" from a match's groups."""
    if not template:
        return ""
    result = template
    for index, group in enumerate(match.groups(), start=1):
        value = group or ""
        ternary = re.search(rf"\\{index}\?([^:]*):(.*)$", result)
        if ternary:
            result = result.replace(ternary.group(0), ternary.group(1) if value else ternary.group(2))
        result = result.replace(f"\\{index}", value)
    return BACK_REFERENCE.sub("", result).strip()


def snippet(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= SNIPPET_LENGTH else text[: SNIPPET_LENGTH - 1] + "…"


def normalise_dom(rule) -> dict[str, dict]:
    """Bring the three ways a "dom" rule can be written to one: selector -> checks."""
    if isinstance(rule, dict):
        return {selector: (checks if isinstance(checks, dict) and checks else {"exists": ""}) for selector, checks in rule.items()}
    return {selector: {"exists": ""} for selector in as_list(rule)}


class Technology:
    """One technology of the fingerprint set, with its patterns compiled."""

    def __init__(self, name: str, raw: dict, categories: dict[int, str], uncompilable: list[str]):
        self.name = name
        self.category_ids = [int(c) for c in as_list(raw.get("cats"))]
        self.categories = [categories.get(c, f"Category {c}") for c in self.category_ids] or ["Miscellaneous"]
        self.website = raw.get("website", "")
        self.description = raw.get("description", "")
        self.requires = [str(r) for r in as_list(raw.get("requires"))]
        self.requires_categories = [int(c) for c in as_list(raw.get("requiresCategory"))]
        self.implies = [self._tagged_name(i) for i in as_list(raw.get("implies"))]
        self.excludes = [self._tagged_name(e)[0] for e in as_list(raw.get("excludes"))]
        self._uncompilable = uncompilable

        self.lists = {kind: self._patterns(raw.get(kind)) for kind in ("url", "html", "text", "css", "scripts", "scriptSrc", "xhr", "robots")}
        self.maps = {
            kind: {str(key).lower(): self._patterns(value) for key, value in (raw.get(kind) or {}).items()}
            for kind in ("headers", "cookies", "meta")
        }
        self.js = {str(chain): self._patterns(value) for chain, value in (raw.get("js") or {}).items()}
        self.dns = {str(kind).upper(): self._patterns(value) for kind, value in (raw.get("dns") or {}).items()}
        self.probe = {str(path): self._patterns(value) for path, value in (raw.get("probe") or {}).items()}
        self.cert_issuer = self._patterns(raw.get("certIssuer"))
        self.dom: dict[str, dict] = {}
        for selector, checks in normalise_dom(raw.get("dom")).items():
            self.dom[selector] = {
                "exists": self._patterns(checks["exists"]) if "exists" in checks else [],
                "text": self._patterns(checks["text"]) if "text" in checks else [],
                "attributes": {str(k): self._patterns(v) for k, v in (checks.get("attributes") or {}).items()},
                "properties": {str(k): self._patterns(v) for k, v in (checks.get("properties") or {}).items()},
            }

    @staticmethod
    def _tagged_name(raw: str) -> tuple[str, int]:
        parts = str(raw).split(TAG_SEPARATOR)
        confidence = 100
        for tag in parts[1:]:
            key, _, value = tag.partition(":")
            if key == "confidence" and value.isdigit():
                confidence = min(100, int(value))
        return parts[0], confidence

    def _patterns(self, value) -> list[Pattern]:
        compiled = []
        for raw in as_list(value):
            pattern = parse_pattern(raw)
            if pattern is None:
                self._uncompilable.append(f"{self.name}: {raw}")
            else:
                compiled.append(pattern)
        return compiled


class Corpus:
    """A site's evidence gathered across its pages, each value kept once with the page it came from."""

    def __init__(self, site: Site):
        self.pages = site.pages
        self.scripts: dict[str, tuple[str, str]] = {}
        self.script_src: dict[str, str] = {}
        self.xhr: dict[str, str] = {}
        self.headers: dict[str, dict[str, str]] = {}
        self.cookies: dict[str, dict[str, str]] = {}
        self.meta: dict[str, dict[str, str]] = {}
        self.dom: dict[str, tuple[dict, str]] = {}
        self.js: dict[str, tuple[str, str]] = {}
        for page in site.pages:
            for key, source in page.scripts.items():
                self.scripts.setdefault(key, (source, page.url))
            for src in page.script_src:
                self.script_src.setdefault(src, page.url)
            for host in page.xhr_hosts:
                self.xhr.setdefault(host, page.url)
            for name, values in page.headers.items():
                for value in values:
                    self.headers.setdefault(name, {}).setdefault(value, page.url)
            for name, value in page.cookies.items():
                self.cookies.setdefault(name, {}).setdefault(value, page.url)
            for name, values in page.meta.items():
                for value in values:
                    self.meta.setdefault(name, {}).setdefault(value, page.url)
            for selector, found in page.dom.items():
                if found.get("count") and selector not in self.dom:
                    self.dom[selector] = (found, page.url)
            for chain, value in page.js.items():
                self.js.setdefault(chain, (value, page.url))
        self.dns = {kind.upper(): values for kind, values in site.dns.items()}
        self.cert_issuer = site.cert_issuer
        self.robots = site.robots or ""
        self.probes = site.probes


class Engine:
    def __init__(self, technologies: dict[str, dict], categories: dict[int, str]):
        self.uncompilable: list[str] = []
        self.technologies = {
            name: Technology(name, raw, categories, self.uncompilable) for name, raw in technologies.items() if isinstance(raw, dict)
        }

    def browser_queries(self) -> dict:
        """What the browser must look up in each page for the "dom" and "js" rules."""
        selectors: dict[str, dict] = {}
        chains: set[str] = set()
        for technology in self.technologies.values():
            chains.update(technology.js)
            for selector, checks in technology.dom.items():
                wanted = selectors.setdefault(selector, {"attributes": set(), "properties": set(), "text": False})
                wanted["attributes"].update(checks["attributes"])
                wanted["properties"].update(checks["properties"])
                wanted["text"] = wanted["text"] or bool(checks["text"])
        return {
            "dom": [
                {"selector": s, "attributes": sorted(w["attributes"]), "properties": sorted(w["properties"]), "text": w["text"]}
                for s, w in sorted(selectors.items())
            ],
            "js": sorted(chains),
        }

    def probe_paths(self) -> list[str]:
        return sorted({path for technology in self.technologies.values() for path in technology.probe})

    # -- matching ---------------------------------------------------------------------------

    @staticmethod
    def _hit(kind: str, label: str, value: str, page: str, pattern: Pattern, hits: list[Hit]) -> None:
        match = pattern.search(value)
        if match is None:
            return
        shown = match.group(0) if pattern.regex.pattern and len(value) > SNIPPET_LENGTH else value
        detail = f"{label}: {snippet(shown)}" if shown else label
        hits.append(Hit(kind, detail, page, pattern.confidence, resolve_version(pattern.version, match), pattern.source))

    def _evaluate(self, technology: Technology, corpus: Corpus) -> list[Hit]:
        hits: list[Hit] = []
        page_texts = {
            "url": lambda page: page.url,
            "html": lambda page: page.html,
            "text": lambda page: page.text,
            "css": lambda page: page.css,
        }
        for kind, read in page_texts.items():
            for pattern in technology.lists[kind]:
                for page in corpus.pages:
                    self._hit(kind, {"url": "page address", "html": "page source", "text": "page text", "css": "stylesheet"}[kind], read(page), page.url, pattern, hits)
        for pattern in technology.lists["scripts"]:
            for key, (source, page) in corpus.scripts.items():
                self._hit("scripts", f"script source {key}", source, page, pattern, hits)
        for pattern in technology.lists["scriptSrc"]:
            for src, page in corpus.script_src.items():
                self._hit("scriptSrc", "script address", src, page, pattern, hits)
        for pattern in technology.lists["xhr"]:
            for host, page in corpus.xhr.items():
                self._hit("xhr", "request to", host, page, pattern, hits)
        for pattern in technology.lists["robots"]:
            self._hit("robots", "robots.txt", corpus.robots, "", pattern, hits)
        for pattern in technology.cert_issuer:
            self._hit("certIssuer", "certificate issuer", corpus.cert_issuer, "", pattern, hits)
        for kind, label, values in (("headers", "header", corpus.headers), ("cookies", "cookie", corpus.cookies), ("meta", "meta tag", corpus.meta)):
            for name, patterns in technology.maps[kind].items():
                for value, page in values.get(name, {}).items():
                    for pattern in patterns:
                        self._hit(kind, f"{label} {name}", value, page, pattern, hits)
        for chain, patterns in technology.js.items():
            if chain in corpus.js:
                value, page = corpus.js[chain]
                for pattern in patterns:
                    self._hit("js", f"JavaScript global {chain}", value, page, pattern, hits)
        for kind, patterns in technology.dns.items():
            for value in corpus.dns.get(kind, []):
                for pattern in patterns:
                    self._hit("dns", f"{kind} record", value, "", pattern, hits)
        for path, patterns in technology.probe.items():
            body = corpus.probes.get(path)
            if body is not None:
                for pattern in patterns:
                    self._hit("probe", f"response at {path}", body, "", pattern, hits)
        for selector, checks in technology.dom.items():
            if selector not in corpus.dom:
                continue
            found, page = corpus.dom[selector]
            for pattern in checks["exists"]:
                hits.append(Hit("dom", f"element {selector}", page, pattern.confidence, "", pattern.source))
            for pattern in checks["text"]:
                for text in found.get("text", []):
                    self._hit("dom", f"text of {selector}", text, page, pattern, hits)
            for group in ("attributes", "properties"):
                for name, patterns in checks[group].items():
                    for value in found.get(group, {}).get(name, []):
                        for pattern in patterns:
                            self._hit("dom", f"{name} of {selector}", value, page, pattern, hits)
        return hits

    def _detection(self, technology: Technology, hits: list[Hit]) -> Detection:
        by_pattern: dict[tuple[str, str], Hit] = {}
        for hit in hits:
            by_pattern.setdefault((hit.kind, hit.pattern), hit)
        kept = list(by_pattern.values())
        confidence = min(100, sum(hit.confidence for hit in kept))
        version = max((hit.version for hit in hits), key=len, default="")
        return Detection(technology.name, technology.categories, confidence, version, technology.website, technology.description, kept)

    def detect(self, site: Site) -> list[Detection]:
        corpus = Corpus(site)
        found: dict[str, Detection] = {}
        waiting = dict(self.technologies)
        while True:
            # A technology that requires another is only looked for once the other is found.
            ready = [technology for technology in waiting.values() if self._ready(technology, found)]
            if not ready:
                break
            for technology in ready:
                del waiting[technology.name]
                hits = self._evaluate(technology, corpus)
                if hits:
                    detection = self._detection(technology, hits)
                    if detection.confidence > 0:
                        found[technology.name] = detection

        queue = list(found)
        while queue:
            name = queue.pop()
            source = found[name]
            for implied, confidence in self.technologies[name].implies:
                technology = self.technologies.get(implied)
                if technology is None:
                    continue
                confidence = min(confidence, source.confidence)
                existing = found.get(implied)
                if existing is None:
                    found[implied] = Detection(implied, technology.categories, confidence, "", technology.website, technology.description, [], [name])
                    queue.append(implied)
                elif name not in existing.implied_by:
                    existing.implied_by.append(name)
                    if confidence > existing.confidence:
                        existing.confidence = confidence
                        queue.append(implied)

        for name in list(found):
            if name in found:
                for excluded in self.technologies[name].excludes:
                    if excluded != name:
                        found.pop(excluded, None)
        return sorted(found.values(), key=lambda d: (d.categories[0].lower(), d.name.lower()))

    def _ready(self, technology: Technology, found: dict[str, Detection]) -> bool:
        if any(required not in found for required in technology.requires):
            return False
        if technology.requires_categories:
            categories = {c for name in found for c in self.technologies[name].category_ids}
            return bool(categories.intersection(technology.requires_categories))
        return True
