"""Facts read straight from the evidence that are not technologies: mail setup, domain
verifications, tracker IDs, security headers and crawler rules."""

from __future__ import annotations

import re
import urllib.parse

from .evidence import Site

VERIFICATION = re.compile(r"^\s*([A-Za-z0-9][\w.-]*?(?:verif\w*|validation|challenge|delegation|-code)[\w-]*|MS|docusign|amazonses)\s*[=:]\s*(\S.*)$")
SECURITY_HEADERS = {
    "strict-transport-security": "Forces HTTPS on later visits",
    "content-security-policy": "Limits what the page may load and run",
    "x-frame-options": "Stops other sites framing the page",
    "x-content-type-options": "Stops the browser guessing file types",
    "referrer-policy": "Limits what is sent in the Referer header",
    "permissions-policy": "Limits browser features such as camera and location",
}
SPF_MECHANISM = re.compile(r"\b(?:include|redirect)[:=]([\w.-]+)", re.IGNORECASE)


def mail(site: Site) -> dict:
    spf = [record for record in site.dns.get("TXT", []) if record.lower().startswith("v=spf1")]
    dmarc = [record for record in site.dmarc if record.lower().startswith("v=dmarc1")]
    policy = ""
    if dmarc:
        found = re.search(r"\bp\s*=\s*(\w+)", dmarc[0], re.IGNORECASE)
        policy = found.group(1).lower() if found else ""
    return {
        "mx": site.dns.get("MX", []),
        "spf": spf,
        "spf_includes": sorted({host.lower().rstrip(".") for record in spf for host in SPF_MECHANISM.findall(record)}),
        "dmarc": dmarc,
        "dmarc_policy": policy,
    }


def verifications(site: Site, names: dict[str, str]) -> list[dict]:
    """Services the domain owner has proven ownership to, read from TXT records."""
    known = {key.lower(): service for key, service in names.items()}
    found: dict[str, dict] = {}
    for record in site.dns.get("TXT", []):
        match = VERIFICATION.match(record)
        if not match:
            continue
        key = match.group(1)
        service = known.get(key.lower(), "")
        found.setdefault(key.lower(), {"key": key, "service": service, "recognised": bool(service)})
    return sorted(found.values(), key=lambda item: (not item["recognised"], (item["service"] or item["key"]).lower()))


def identifiers(site: Site, rules: list[dict]) -> list[dict]:
    """Account and tracker IDs seen in request addresses, page source and inline scripts."""
    compiled = [(rule["name"], re.compile(rule["pattern"])) for rule in rules]
    found: dict[tuple[str, str], str] = {}
    for page in site.pages:
        inline = [source for key, source in page.scripts.items() if key.startswith("inline ")]
        for text in (*page.request_urls, page.html, *inline):
            for name, pattern in compiled:
                for match in pattern.finditer(text):
                    found.setdefault((name, match.group(1)), page.url)
    return [{"name": name, "value": value, "page": page} for (name, value), page in sorted(found.items())]


def contacted_hosts(site: Site) -> list[dict]:
    """Every other host the pages loaded something from, with how many requests went to it."""
    own = site.domain.removeprefix("www.")
    counts: dict[str, int] = {}
    for page in site.pages:
        for url in page.request_urls:
            host = (urllib.parse.urlsplit(url).hostname or "").lower()
            if host and host != own and not host.endswith(f".{own}"):
                counts[host] = counts.get(host, 0) + 1
    return [{"host": host, "requests": count} for host, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]


def security_headers(site: Site) -> list[dict]:
    """Security headers on the first page that was read."""
    page = next((p for p in site.pages if not p.blocked), None)
    if page is None:
        return []
    report = []
    for header, purpose in SECURITY_HEADERS.items():
        values = page.headers.get(header, [])
        if header == "content-security-policy" and not values and page.headers.get("content-security-policy-report-only"):
            report.append({"header": header, "purpose": purpose, "present": False, "value": "report-only: not enforced"})
            continue
        report.append({"header": header, "purpose": purpose, "present": bool(values), "value": values[0] if values else ""})
    return report


def robots(site: Site) -> dict:
    """Which crawlers robots.txt shuts out of the whole site, and the sitemaps it names."""
    if site.robots is None:
        return {"present": False, "blocked_agents": [], "sitemaps": []}
    blocked: list[str] = []
    sitemaps: list[str] = []
    agents: list[str] = []
    in_rules = False
    for line in site.robots.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        field, value = (part.strip() for part in line.split(":", 1))
        field = field.lower()
        if field == "user-agent":
            if in_rules:
                agents, in_rules = [], False
            agents.append(value)
        elif field in ("disallow", "allow", "crawl-delay"):
            in_rules = True
            if field == "disallow" and value == "/":
                blocked.extend(agent for agent in agents if agent not in blocked)
        elif field == "sitemap" and value not in sitemaps:
            sitemaps.append(value)
    return {"present": True, "blocked_agents": blocked, "sitemaps": sitemaps}
