"""What was collected from a site, before anything is matched."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Page:
    url: str
    status: int | None = None
    headers: dict[str, list[str]] = field(default_factory=dict)  # names in lower case
    cookies: dict[str, str] = field(default_factory=dict)  # names in lower case
    html: str = ""
    text: str = ""
    meta: dict[str, list[str]] = field(default_factory=dict)  # names in lower case
    script_src: list[str] = field(default_factory=list)
    scripts: dict[str, str] = field(default_factory=dict)  # script URL or "inline #n" -> source
    css: str = ""
    xhr_hosts: list[str] = field(default_factory=list)
    request_urls: list[str] = field(default_factory=list)
    # selector -> {"count": int, "text": [str], "attributes": {name: [str]}, "properties": {name: [str]}}
    dom: dict[str, dict] = field(default_factory=dict)
    js: dict[str, str] = field(default_factory=dict)  # property chain -> value as text
    blocked: str | None = None  # why the page could not be read, when it could not


@dataclass
class Site:
    domain: str
    pages: list[Page] = field(default_factory=list)
    dns: dict[str, list[str]] = field(default_factory=dict)  # record type -> values, apex and www
    dmarc: list[str] = field(default_factory=list)
    cert_issuer: str = ""
    cert_subject: str = ""
    robots: str | None = None
    probes: dict[str, str | None] = field(default_factory=dict)  # path -> body, None when absent
    redirects: list[dict] = field(default_factory=list)  # {"from": url, "chain": [{"url", "status"}]}
    addresses: list[dict] = field(default_factory=list)  # {"ip", "asn", "network", "country"}
    subdomains: list[str] = field(default_factory=list)
    screenshot: bytes | None = None  # the home page as a JPEG, when it was read
    notes: list[str] = field(default_factory=list)  # what could not be collected, and why
