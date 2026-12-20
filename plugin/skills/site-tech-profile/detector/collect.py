"""Collects evidence from a site: its pages in a browser, its DNS, its certificate, its
robots.txt, its redirects, the networks behind its addresses and its subdomains.

Each part records what it could not get in Site.notes and lets the rest go on. A page that
answers with a bot check is marked blocked and is not read; nothing here tries to get past one.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable

import dns.exception
import dns.resolver
from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import TimeoutError as PlaywrightTimeout
from playwright.sync_api import sync_playwright

from .evidence import Page, Site

USER_AGENT = "site-tech-profile"
PAGE_TIMEOUT_MS = 30_000
SETTLE_TIMEOUT_MS = 8_000
LATE_TAG_WAIT_MS = 1_500
REQUEST_TIMEOUT_MS = 15_000
NETWORK_TIMEOUT_SECONDS = 10
CERTIFICATE_LOG_TIMEOUT_SECONDS = 30
CERTIFICATE_LOG_ATTEMPTS = 3
CERTIFICATE_LOG_RETRY_SECONDS = 4
MAX_SCRIPT_CHARS = 400_000  # of one script
MAX_SCRIPTS_TOTAL_CHARS = 12_000_000  # of all scripts of a site
MAX_CSS_CHARS = 1_500_000  # of one page
MAX_HTML_CHARS = 3_000_000
MAX_REQUEST_URLS = 3_000
MAX_SUBDOMAINS = 300
MAX_REDIRECTS = 10
SCREENSHOT_QUALITY = 72
BLOCKED_STATUSES = {401, 403, 429, 503}
BLOCKED_TITLE = re.compile(r"just a moment|attention required|access denied|are you a (?:robot|human)|captcha|verify (?:you are|that you are) human|pardon our interruption", re.IGNORECASE)
SKIPPED_LINK = re.compile(r"\.(?:pdf|jpe?g|png|gif|webp|svg|zip|mp4|mp3|xml|json|css|js)$|log-?out|sign-?out", re.IGNORECASE)
PAGE_KINDS = [  # in the order pages are chosen, so a contact page is read whenever the site links one
    re.compile(r"/(?:pages/)?contact(?:[-_]?us)?(?:/|$|\.)", re.IGNORECASE),
    re.compile(r"/(?:products?|p|item|dp)/[^/]+", re.IGNORECASE),
    re.compile(r"/(?:collections?|categor(?:y|ies)|shop|store)(?:/|$)", re.IGNORECASE),
    re.compile(r"/(?:cart|basket|bag)(?:/|$)", re.IGNORECASE),
    re.compile(r"/(?:blogs?|news|articles?|stories)(?:/|$)", re.IGNORECASE),
    re.compile(r"/(?:pages/|about|contact|support|help)", re.IGNORECASE),
]

IN_PAGE = r"""
(queries) => {
  const cap = (value, length) => String(value).slice(0, length);
  const dom = {};
  for (const query of queries.dom) {
    let nodes;
    try { nodes = document.querySelectorAll(query.selector); } catch (error) { continue; }
    if (!nodes.length) continue;
    const sample = Array.from(nodes).slice(0, 25);
    const found = { count: nodes.length, text: [], attributes: {}, properties: {} };
    if (query.text) found.text = sample.map((node) => cap(node.textContent || "", 2000));
    for (const name of query.attributes) {
      const values = sample.filter((node) => node.hasAttribute(name)).map((node) => cap(node.getAttribute(name), 1000));
      if (values.length) found.attributes[name] = values;
    }
    for (const name of query.properties) {
      const values = sample
        .filter((node) => Object.prototype.hasOwnProperty.call(node, name))
        .map((node) => (typeof node[name] === "string" || typeof node[name] === "number" ? cap(node[name], 1000) : String(!!node[name])));
      if (values.length) found.properties[name] = values;
    }
    dom[query.selector] = found;
  }
  const js = {};
  const missing = {};
  for (const chain of queries.js) {
    let value = window;
    try {
      for (const part of chain.split(".")) {
        value = value && value instanceof Object && Object.prototype.hasOwnProperty.call(value, part) ? value[part] : missing;
        if (value === missing) break;
      }
    } catch (error) { value = missing; }
    if (value === missing) continue;
    js[chain] = typeof value === "string" || typeof value === "number" ? cap(value, 1000) : String(!!value);
  }
  const meta = {};
  for (const node of document.querySelectorAll("meta[name], meta[property]")) {
    const key = (node.getAttribute("name") || node.getAttribute("property") || "").toLowerCase();
    if (!key) continue;
    (meta[key] = meta[key] || []).push(cap(node.getAttribute("content") || "", 2000));
  }
  return {
    dom, js, meta,
    title: document.title || "",
    text: cap(document.body ? document.body.innerText || "" : "", 500000),
    scriptSrc: Array.from(document.querySelectorAll("script[src]")).map((node) => node.src).filter(Boolean),
    inlineScripts: Array.from(document.querySelectorAll("script:not([src])")).map((node) => cap(node.textContent || "", 200000)).filter(Boolean),
    inlineStyles: Array.from(document.querySelectorAll("style")).map((node) => cap(node.textContent || "", 200000)).join("\n"),
    links: Array.from(document.querySelectorAll("a[href]")).map((node) => node.href).filter(Boolean),
  };
}
"""


class CollectionError(RuntimeError):
    """Nothing useful could be collected, with the reason in words."""


def _say(progress: Callable[[str], None] | None, message: str) -> None:
    if progress:
        progress(message)


def _first_line(error: Exception) -> str:
    return str(error).strip().splitlines()[0] if str(error).strip() else type(error).__name__


# -- DNS ------------------------------------------------------------------------------------


def _resolver() -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = NETWORK_TIMEOUT_SECONDS
    return resolver


def _lookup(resolver: dns.resolver.Resolver, name: str, kind: str) -> list[str]:
    """Values of one record type, or an empty list when there are none. Raises NXDOMAIN."""
    try:
        answer = resolver.resolve(name, kind)
    except dns.resolver.NXDOMAIN:
        raise
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout, dns.exception.DNSException):
        return []
    values = []
    for record in answer:
        if kind == "MX":
            values.append(str(record.exchange).rstrip(".").lower())
        elif kind in ("NS", "CNAME"):
            values.append(str(record.target).rstrip(".").lower())
        elif kind == "TXT":
            values.append(b"".join(record.strings).decode("utf-8", "replace"))
        elif kind == "SOA":
            values.append(f"{str(record.mname).rstrip('.').lower()} {str(record.rname).rstrip('.').lower()}")
        else:
            values.append(record.to_text())
    return sorted(set(values))


def collect_dns(site: Site) -> None:
    resolver = _resolver()
    apex = site.domain
    try:
        for kind in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"):
            site.dns[kind] = _lookup(resolver, apex, kind)
    except dns.resolver.NXDOMAIN as error:
        raise CollectionError(f"{apex} does not exist in DNS.") from error
    if not apex.startswith("www."):
        for kind in ("A", "AAAA", "CNAME"):
            try:
                extra = _lookup(resolver, f"www.{apex}", kind)
            except dns.resolver.NXDOMAIN:
                break
            site.dns[kind] = sorted(set(site.dns[kind]) | set(extra))
    try:
        site.dmarc = _lookup(resolver, f"_dmarc.{apex}", "TXT")
    except dns.resolver.NXDOMAIN:
        site.dmarc = []


def collect_addresses(site: Site) -> None:
    """The network behind each address, from Team Cymru's public DNS service."""
    resolver = _resolver()
    names: dict[str, str] = {}
    for text in [*site.dns.get("A", []), *site.dns.get("AAAA", [])]:
        entry = {"ip": text, "asn": "", "network": "", "country": ""}
        site.addresses.append(entry)
        try:
            address = ipaddress.ip_address(text)
            pointer = address.reverse_pointer.removesuffix(".in-addr.arpa").removesuffix(".ip6.arpa")
            zone = "origin.asn.cymru.com" if address.version == 4 else "origin6.asn.cymru.com"
            origin = _lookup(resolver, f"{pointer}.{zone}", "TXT")
            if not origin:
                continue
            fields = [part.strip() for part in origin[0].split("|")]
            entry["asn"] = fields[0].split()[0]
            entry["country"] = fields[2] if len(fields) > 2 else ""
            if entry["asn"] not in names:
                described = _lookup(resolver, f"AS{entry['asn']}.asn.cymru.com", "TXT")
                names[entry["asn"]] = described[0].split("|")[-1].strip() if described else ""
            entry["network"] = names[entry["asn"]]
        except (ValueError, IndexError, dns.resolver.NXDOMAIN):
            continue
    if site.addresses and not any(entry["asn"] for entry in site.addresses):
        site.notes.append("The network behind the site's addresses could not be looked up.")


# -- certificate, redirects, certificate log ------------------------------------------------


def collect_certificate(site: Site) -> None:
    try:
        context = ssl.create_default_context()
        with socket.create_connection((site.domain, 443), timeout=NETWORK_TIMEOUT_SECONDS) as raw:
            with context.wrap_socket(raw, server_hostname=site.domain) as secured:
                certificate = secured.getpeercert()
    except (OSError, ssl.SSLError) as error:
        site.notes.append(f"The certificate could not be read: {_first_line(error)}.")
        return

    def named(field: str) -> dict[str, str]:
        return {key: value for group in certificate.get(field, ()) for key, value in group}

    issuer, subject = named("issuer"), named("subject")
    site.cert_issuer = " ".join(part for part in (issuer.get("organizationName", ""), issuer.get("commonName", "")) if part)
    site.cert_subject = subject.get("commonName", "")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _follow(url: str) -> list[dict]:
    opener = urllib.request.build_opener(_NoRedirect)
    chain: list[dict] = []
    for _ in range(MAX_REDIRECTS):
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*"})
        try:
            with opener.open(request, timeout=NETWORK_TIMEOUT_SECONDS) as response:
                chain.append({"url": url, "status": response.status})
                return chain
        except urllib.error.HTTPError as error:
            chain.append({"url": url, "status": error.code})
            target = error.headers.get("Location") if 300 <= error.code < 400 else None
            if not target:
                return chain
            url = urllib.parse.urljoin(url, target)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
            chain.append({"url": url, "status": None, "error": _first_line(getattr(error, "reason", error) if isinstance(error, urllib.error.URLError) else error)})
            return chain
    chain.append({"url": url, "status": None, "error": f"more than {MAX_REDIRECTS} redirects"})
    return chain


def collect_redirects(site: Site) -> None:
    bare = site.domain.removeprefix("www.")
    for start in (f"http://{bare}/", f"https://{bare}/", f"http://www.{bare}/", f"https://www.{bare}/"):
        site.redirects.append({"from": start, "chain": _follow(start)})


def collect_subdomains(site: Site) -> None:
    """Names under the domain that appear in public certificate logs, from crt.sh."""
    bare = site.domain.removeprefix("www.")
    url = "https://crt.sh/?" + urllib.parse.urlencode({"q": f"%.{bare}", "output": "json"})
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    entries = None
    for attempt in range(CERTIFICATE_LOG_ATTEMPTS):
        try:
            with urllib.request.urlopen(request, timeout=CERTIFICATE_LOG_TIMEOUT_SECONDS) as response:
                entries = json.loads(response.read())
            break
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as error:
            failure = _first_line(error)
            if attempt + 1 < CERTIFICATE_LOG_ATTEMPTS:
                time.sleep(CERTIFICATE_LOG_RETRY_SECONDS)
    if entries is None:
        site.notes.append(f"Subdomains could not be read from the certificate log at crt.sh: {failure}.")
        return
    names: set[str] = set()
    for entry in entries if isinstance(entries, list) else []:
        for name in str(entry.get("name_value", "")).splitlines():
            name = name.strip().lower().removeprefix("*.")
            if name.endswith(f".{bare}") and re.fullmatch(r"[a-z0-9.-]+", name):
                names.add(name)
    ordered = sorted(names, key=lambda name: (name.count("."), name))
    if len(ordered) > MAX_SUBDOMAINS:
        site.notes.append(f"The certificate log lists {len(ordered)} subdomains; the first {MAX_SUBDOMAINS} are shown.")
    site.subdomains = ordered[:MAX_SUBDOMAINS]


# -- pages ----------------------------------------------------------------------------------


def same_site(url: str, home: str) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").removeprefix("www.")
    return bool(host) and host == (urllib.parse.urlsplit(home).hostname or "").removeprefix("www.")


def choose_pages(links: list[str], home: str, limit: int) -> list[str]:
    """Pick up to `limit` internal pages of different kinds: a product, a listing, the cart, an article, an information page."""
    if limit <= 0:
        return []
    home_path = urllib.parse.urlsplit(home).path.rstrip("/")
    candidates: dict[str, str] = {}
    for link in links:
        parts = urllib.parse.urlsplit(link)
        if parts.scheme not in ("http", "https") or not same_site(link, home) or SKIPPED_LINK.search(parts.path):
            continue
        path = parts.path.rstrip("/")
        if path == home_path or not path:
            continue
        candidates.setdefault(path, urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", "")))
    chosen: list[str] = []
    for kind in PAGE_KINDS:
        match = next((url for path, url in candidates.items() if kind.search(path) and url not in chosen), None)
        if match:
            chosen.append(match)
    for path in sorted(candidates, key=lambda p: (p.count("/"), len(p))):
        if len(chosen) >= limit:
            break
        if candidates[path] not in chosen:
            chosen.append(candidates[path])
    return chosen[:limit]


class _Browser:
    def __init__(self, site: Site, queries: dict, progress: Callable[[str], None] | None):
        self.site = site
        self.queries = queries
        self.progress = progress
        self.responses: list = []
        self.requests: list = []
        self.seen_scripts: set[str] = set()
        self.script_chars = 0
        self.inline_count = 0
        self.links: list[str] = []

    def visit(self, page, url: str) -> Page:
        _say(self.progress, f"Reading {url}")
        self.responses.clear()
        self.requests.clear()
        record = Page(url=url)
        response = None
        try:
            response = page.goto(url, wait_until="load", timeout=PAGE_TIMEOUT_MS)
        except PlaywrightTimeout:
            self.site.notes.append(f"{url} was still loading after {PAGE_TIMEOUT_MS // 1000} seconds; it was read as far as it had loaded.")
        except PlaywrightError as error:
            record.blocked = f"could not be loaded: {_first_line(error)}"
            return record
        try:
            page.wait_for_load_state("networkidle", timeout=SETTLE_TIMEOUT_MS)
        except PlaywrightTimeout:
            pass
        page.wait_for_timeout(LATE_TAG_WAIT_MS)
        record.url = page.url
        if response is not None:
            record.status = response.status
            for header in response.headers_array():
                record.headers.setdefault(header["name"].lower(), []).append(header["value"])
        try:
            found = page.evaluate(IN_PAGE, self.queries)
        except PlaywrightError as error:
            record.blocked = f"could not be read: {_first_line(error)}"
            return record
        reason = self._blocked(record, found)
        if reason:
            record.blocked = reason
            return record

        record.html = page.content()[:MAX_HTML_CHARS]
        record.text = found["text"]
        record.meta = found["meta"]
        record.dom = found["dom"]
        record.js = found["js"]
        record.script_src = list(dict.fromkeys(found["scriptSrc"]))
        self.links = found["links"]
        for source in found["inlineScripts"]:
            self.inline_count += 1
            record.scripts[f"inline #{self.inline_count}"] = source
        css = [found["inlineStyles"]]
        hosts: dict[str, None] = {}
        urls: dict[str, None] = {}
        for request in self.requests:
            urls.setdefault(request.url, None)
            if request.resource_type in ("xhr", "fetch"):
                host = urllib.parse.urlsplit(request.url).hostname
                if host:
                    hosts.setdefault(host, None)
        for answer in self.responses:
            kind = answer.request.resource_type
            if kind not in ("script", "stylesheet") or not answer.ok:
                continue
            if kind == "script" and answer.url not in record.script_src:
                record.script_src.append(answer.url)  # scripts added after load are script addresses too
            if kind == "script" and (answer.url in self.seen_scripts or self.script_chars >= MAX_SCRIPTS_TOTAL_CHARS):
                continue
            try:
                body = answer.text()
            except (PlaywrightError, UnicodeDecodeError):
                continue
            if kind == "script":
                self.seen_scripts.add(answer.url)
                record.scripts[answer.url] = body[:MAX_SCRIPT_CHARS]
                self.script_chars += min(len(body), MAX_SCRIPT_CHARS)
            else:
                css.append(body)
        record.css = "\n".join(css)[:MAX_CSS_CHARS]
        record.xhr_hosts = list(hosts)
        record.request_urls = list(urls)[:MAX_REQUEST_URLS]
        try:
            record.cookies = {cookie["name"].lower(): cookie["value"] for cookie in page.context.cookies(page.url)}
        except PlaywrightError:
            pass
        return record

    @staticmethod
    def _blocked(record: Page, found: dict) -> str | None:
        """Say why a page counts as a bot check or a refusal, or None when it is an ordinary page."""
        if "challenge" in " ".join(record.headers.get("cf-mitigated", [])).lower():
            return "the site answered with a Cloudflare challenge"
        title = found.get("title", "")
        if record.status in BLOCKED_STATUSES and (BLOCKED_TITLE.search(title) or len(found.get("text", "")) < 2000):
            return f"the site refused the visit (HTTP {record.status})"
        if BLOCKED_TITLE.search(title) and len(found.get("text", "")) < 2000:
            return f'the site answered with a bot check ("{title.strip()[:80]}")'
        return None

    def fetch_text(self, context, url: str) -> str | None:
        """The body of a URL when it answers 200, fetched in the browser's own session."""
        try:
            answer = context.request.get(url, timeout=REQUEST_TIMEOUT_MS, max_redirects=3)
            return answer.text()[:MAX_HTML_CHARS] if answer.status == 200 else None
        except (PlaywrightError, UnicodeDecodeError):
            return None


def collect_pages(site: Site, queries: dict, probe_paths: list[str], max_pages: int, progress: Callable[[str], None] | None) -> None:
    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True)
        except PlaywrightError as error:
            raise CollectionError(
                "Chromium for Playwright could not be started. Install it once with "
                "'uv run --project <the skill folder> playwright install chromium'. "
                f"({_first_line(error)})"
            ) from error
        try:
            context = browser.new_context(locale="en-US", viewport={"width": 1366, "height": 900})
            page = context.new_page()
            session = _Browser(site, queries, progress)
            page.on("response", session.responses.append)
            page.on("request", session.requests.append)

            home = session.visit(page, f"https://{site.domain}/")
            if home.blocked and home.status is None:
                home = session.visit(page, f"http://{site.domain}/")
            site.pages.append(home)
            if home.blocked:
                site.notes.append(f"The home page was not read: {home.blocked}.")
            else:
                try:
                    site.screenshot = page.screenshot(type="jpeg", quality=SCREENSHOT_QUALITY)
                except PlaywrightError as error:
                    site.notes.append(f"No picture of the home page could be taken: {_first_line(error)}.")
                origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(home.url))
                for url in choose_pages(session.links, home.url, max_pages - 1):
                    visited = session.visit(page, url)
                    site.pages.append(visited)
                    if visited.blocked:
                        site.notes.append(f"{url} was not read: {visited.blocked}.")
                site.robots = session.fetch_text(context, f"{origin}/robots.txt")
                if site.robots is not None and "<html" in site.robots[:500].lower():
                    site.robots = None
                for path in probe_paths:
                    site.probes[path] = session.fetch_text(context, origin + path)
        finally:
            browser.close()


def collect(domain: str, queries: dict, probe_paths: list[str], max_pages: int = 5, certificate_log: bool = True, progress: Callable[[str], None] | None = None) -> Site:
    """Collect everything about one domain. Raises CollectionError when the domain does not exist."""
    site = Site(domain=domain)
    _say(progress, f"Looking up DNS for {domain}")
    collect_dns(site)
    if not site.dns.get("A") and not site.dns.get("AAAA"):
        raise CollectionError(f"{domain} has no address in DNS, so there is no site to visit.")
    collect_addresses(site)
    collect_certificate(site)
    collect_redirects(site)
    collect_pages(site, queries, probe_paths, max_pages, progress)
    if certificate_log:
        _say(progress, "Reading subdomains from the certificate log")
        collect_subdomains(site)
    return site


def to_stderr(message: str) -> None:
    print(message, file=sys.stderr, flush=True)
