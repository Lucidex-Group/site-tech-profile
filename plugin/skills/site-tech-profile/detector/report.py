"""Turns the evidence and the detections into the profile: its JSON data and a Markdown report."""

from __future__ import annotations

import datetime
import json
from pathlib import Path

from . import contacts, facts
from .evidence import Site
from .fingerprints import FingerprintSet
from .match import Detection, Engine

# The page that shows the library. It holds no data: it loads library.json, published beside
# it, and from there the profile file of whichever site the reader picks.
VIEW = Path(__file__).resolve().parent.parent / "assets" / "profile-library.html"
LIBRARY_FILE = "library.json"
SCREENSHOT_FILE = "screenshot.jpg"
GALLERY_FILE = "gallery-{}.json"  # in a site's folder, numbered from 0: the larger product pictures a gallery shows
THUMBNAIL_FILE = "thumbnails.json"  # in a site's folder: the small product pictures of its commerce entry
# The categories that say what a site is built on, in the order they are worth naming.
BUILT_ON = ("Ecommerce", "CMS", "Static site generator", "Web frameworks", "JavaScript frameworks", "PaaS", "CDN")
BUILT_ON_LIMIT = 4
COMMERCE_CATEGORY = "Ecommerce"
MARKDOWN_PRODUCTS = 25


def build_profile(site: Site, detections: list[Detection], engine: Engine, fingerprints: FingerprintSet) -> dict:
    read = [page for page in site.pages if not page.blocked]
    notes = list(site.notes)
    if engine.uncompilable:
        notes.append(f"{len(engine.uncompilable)} fingerprint patterns could not be compiled and were skipped.")
    return {
        "domain": site.domain,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "fingerprints": {
            "repository": fingerprints.repository,
            "commit": fingerprints.commit,
            "technologies": len(engine.technologies),
        },
        "summary": {
            "technologies": len(detections),
            "categories": len({category for d in detections for category in d.categories}),
            "pages_read": len(read),
            "pages_blocked": len(site.pages) - len(read),
        },
        "technologies": [
            {
                "name": d.name,
                "categories": d.categories,
                "confidence": d.confidence,
                "version": d.version,
                "website": d.website,
                "description": d.description,
                "implied_by": d.implied_by,
                "evidence": [{"kind": h.kind, "detail": h.detail, "page": h.page} for h in d.hits],
            }
            for d in detections
        ],
        "identifiers": facts.identifiers(site, fingerprints.own_rules.get("identifiers", [])),
        "contacted_hosts": facts.contacted_hosts(site),
        "mail": facts.mail(site),
        "verifications": facts.verifications(site, fingerprints.own_rules.get("verifications", {})),
        "dns": {kind: values for kind, values in site.dns.items() if values},
        "addresses": site.addresses,
        "certificate": {"issuer": site.cert_issuer, "subject": site.cert_subject},
        "redirects": site.redirects,
        "security_headers": facts.security_headers(site),
        "robots": facts.robots(site),
        "subdomains": site.subdomains,
        "contacts": contacts.contacts(site),
        "commerce": None,  # filled in by the command, which reads the store's platform after detection
        "pages": [{"url": page.url, "status": page.status, "blocked": page.blocked or ""} for page in site.pages],
        "notes": notes,
    }


def by_category(profile: dict) -> dict[str, list[dict]]:
    groups: dict[str, list[dict]] = {}
    for technology in profile["technologies"]:
        groups.setdefault(technology["categories"][0], []).append(technology)
    return dict(sorted(groups.items(), key=lambda item: item[0].lower()))


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_markdown(profile: dict) -> str:
    summary = profile["summary"]
    lines = [
        f"# Technology profile: {profile['domain']}",
        "",
        f"Collected {profile['generated_at']} by visiting the site and reading its DNS, certificate and robots.txt. "
        f"{summary['technologies']} technologies in {summary['categories']} categories, from {summary['pages_read']} pages read"
        + (f" ({summary['pages_blocked']} not read)." if summary["pages_blocked"] else "."),
        "",
    ]
    if profile["notes"]:
        lines += ["## What could not be collected", ""] + [f"- {note}" for note in profile["notes"]] + [""]

    lines += ["## Technologies", ""]
    if not profile["technologies"]:
        lines += ["None detected.", ""]
    for category, technologies in by_category(profile).items():
        lines += [f"### {category}", "", "| Technology | Version | Confidence | Evidence |", "| --- | --- | --- | --- |"]
        for technology in technologies:
            if technology["evidence"]:
                evidence = technology["evidence"][0]["detail"]
                more = len(technology["evidence"]) - 1
                evidence += f" (and {more} more)" if more else ""
            else:
                evidence = "implied by " + ", ".join(technology["implied_by"])
            lines.append(f"| {_cell(technology['name'])} | {_cell(technology['version'])} | {technology['confidence']}% | {_cell(evidence)} |")
        lines.append("")

    lines += contacts_markdown(profile["contacts"])

    lines += ["## Trackers and account IDs", ""]
    if profile["identifiers"]:
        lines += ["| Kind | ID |", "| --- | --- |"] + [f"| {_cell(i['name'])} | `{_cell(i['value'])}` |" for i in profile["identifiers"]]
    else:
        lines.append("None found.")
    lines.append("")

    mail = profile["mail"]
    lines += ["## Email and DNS", ""]
    lines.append("- Mail servers: " + (", ".join(mail["mx"]) or "none"))
    lines.append("- SPF: " + ("; ".join(mail["spf"]) or "no record"))
    if mail["spf_includes"]:
        lines.append("- SPF allows mail from: " + ", ".join(mail["spf_includes"]))
    lines.append("- DMARC: " + (f"policy {mail['dmarc_policy'] or 'not stated'} ({mail['dmarc'][0]})" if mail["dmarc"] else "no record"))
    lines.append("- Name servers: " + (", ".join(profile["dns"].get("NS", [])) or "none found"))
    if profile["verifications"]:
        lines.append("- Domain verified with: " + ", ".join(v["service"] or f"`{v['key']}`" for v in profile["verifications"]))
    lines.append("")

    lines += ["## Hosting", ""]
    if profile["addresses"]:
        lines += ["| Address | Network | Country |", "| --- | --- | --- |"]
        for entry in profile["addresses"]:
            network = f"AS{entry['asn']} {entry['network']}".strip() if entry["asn"] else "unknown"
            lines.append(f"| {entry['ip']} | {_cell(network)} | {entry['country']} |")
        lines.append("")
    certificate = profile["certificate"]
    lines.append("- Certificate issuer: " + (certificate["issuer"] or "not read"))
    for redirect in profile["redirects"]:
        steps = " → ".join(f"{step['url']} ({step['status'] if step['status'] is not None else step.get('error', 'failed')})" for step in redirect["chain"])
        lines.append(f"- {steps}")
    lines.append("")

    lines += ["## Security", ""]
    for header in profile["security_headers"]:
        state = "set" if header["present"] else ("not set" + (f" ({header['value']})" if header["value"] else ""))
        lines.append(f"- `{header['header']}`: {state}")
    robots = profile["robots"]
    if not robots["present"]:
        lines.append("- robots.txt: none found")
    else:
        lines.append("- robots.txt shuts out of the whole site: " + (", ".join(robots["blocked_agents"]) or "no crawler"))
    lines.append("")

    lines += commerce_markdown(profile["commerce"])

    lines += ["## Subdomains", ""]
    lines += [f"- {name}" for name in profile["subdomains"]] or ["None listed."]
    lines.append("")

    lines += ["## Other hosts the pages contacted", ""]
    lines += [f"- {entry['host']} ({entry['requests']})" for entry in profile["contacted_hosts"]] or ["None."]
    lines.append("")

    lines += ["## Pages visited", ""]
    for page in profile["pages"]:
        lines.append(f"- {page['url']}: " + (f"not read, {page['blocked']}" if page["blocked"] else f"read (HTTP {page['status']})"))
    fingerprints = profile["fingerprints"]
    lines += ["", f"Fingerprints: {fingerprints['repository']} at commit {fingerprints['commit'][:12]}, {fingerprints['technologies']} technologies, plus this skill's own rules.", ""]
    return "\n".join(lines)


def write(profile: dict, folder: Path, screenshot: bytes | None = None) -> dict[str, Path]:
    """Write one site's profile: its data, its readable report and the picture of its home page.

    A picture left from an earlier run is removed when this run took none, so the library
    never shows a picture older than the profile beside it.
    """
    folder.mkdir(parents=True, exist_ok=True)
    paths = {"json": folder / "profile.json", "markdown": folder / "profile.md"}
    paths["json"].write_text(json.dumps(profile, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    paths["markdown"].write_text(to_markdown(profile), encoding="utf-8")
    picture = folder / SCREENSHOT_FILE
    if screenshot:
        picture.write_bytes(screenshot)
        paths["picture"] = picture
    else:
        picture.unlink(missing_ok=True)
    return paths


def built_on(profile: dict) -> list[str]:
    """The few technologies that say what the site is built on, for the library's list."""
    names = [name for name in (best_in_category(profile, category) for category in BUILT_ON) if name]
    return names[:BUILT_ON_LIMIT]


def best_in_category(profile: dict, category: str) -> str | None:
    """The technology of a category with the most behind it, by evidence and by what implies it."""
    candidates = [t for t in profile["technologies"] if t["categories"][0] == category]
    if not candidates:
        return None
    return max(candidates, key=lambda t: (len(t["evidence"]) + len(t["implied_by"]), t["confidence"], -len(t["name"])))["name"]


def _money(value: float | None, currency: str) -> str:
    return "unknown" if value is None else f"{value:,.2f} {currency}".strip()


def commerce_markdown(commerce: dict | None) -> list[str]:
    lines = ["## Commerce", ""]
    if not commerce:
        return lines + ["No commerce platform was detected.", ""]
    lines.append(f"Platform: {commerce['platform']}" + (f", read from {commerce['source']}: {commerce['method']}" if commerce["source"] else ""))
    lines += [f"- {note}" for note in commerce["notes"]]
    store, summary = commerce["store"], commerce["summary"]
    currency = store.get("currency", "")
    if store:
        place = ", ".join(part for part in (store["city"], store["province"], store["country"]) if part)
        lines.append(f"- Store: {store['name'] or 'unnamed'}" + (f", {place}" if place else "") + (f", prices in {currency}" if currency else ""))
    if summary:
        read = f"{summary['products']} of {summary['listed']:,} listed products read" if summary["listed"] > summary["products"] else f"{summary['products']} products"
        lines.append(f"- {read} with {summary['variants']} variants, priced from {_money(summary['price_min'], currency)} to {_money(summary['price_max'], currency)}")
        if summary["availability_known"]:
            lines.append(f"- {summary['available']} of {summary['availability_known']} products can be bought now")
        for label, key in (("Vendors", "vendors"), ("Product types", "types")):
            if summary[key]:
                lines.append(f"- {label}: " + ", ".join(f"{group['name']} ({group['products']})" for group in summary[key]))
    if commerce["collections"]:
        lines.append("- Collections: " + ", ".join(c["title"] + (f" ({c['products']})" if c["products"] is not None else "") for c in commerce["collections"]))
    if commerce["products"]:
        shown = commerce["products"][:MARKDOWN_PRODUCTS]
        lines += ["", "| Product | Type | Price | Variants |", "| --- | --- | --- | --- |"]
        for product in shown:
            low, high = product["price_min"], product["price_max"]
            price = _money(low, currency) if low == high else f"{_money(low, '')} to {_money(high, currency)}"
            lines.append(f"| {_cell(product['title'])} | {_cell(product['type'])} | {price} | {product['variants']} |")
        if len(commerce["products"]) > len(shown):
            lines += ["", f"The other {len(commerce['products']) - len(shown)} products are in profile.json."]
    return lines + [""]


def contacts_markdown(found: dict) -> list[str]:
    lines = ["## Contact", ""]
    if not any(found[kind] for kind in ("emails", "phones", "addresses", "social")):
        return lines + ["The pages read publish no contact details.", ""]
    if found["name"]:
        lines.append(f"- Organization: {found['name']}")
    lines += [f"- Email: {email['address']}" for email in found["emails"]]
    lines += [f"- Phone: {phone['number']}" + (f" ({phone['label']})" if phone["label"] else "") for phone in found["phones"]]
    lines += [f"- Address: {place['address']}" for place in found["addresses"]]
    lines += [f"- {account['network']}: {account['url']}" for account in found["social"]]
    return lines + [""]


def _store_figures(commerce: dict | None) -> dict | None:
    """What a site's card says about its store; None when no catalog was read."""
    if not commerce or not commerce["products"]:
        return None
    summary = commerce["summary"]
    return {"products": summary["products"], "listed": summary["listed"], "price_min": summary["price_min"], "price_max": summary["price_max"], "currency": commerce["store"].get("currency", "")}


def write_library(library: Path) -> tuple[Path, list[dict]]:
    """Rewrite the library's index from the profiles in its folder.

    Returns the index file and the files an artifact of the library is made of, each as
    {"as": served path, "path": local file}.
    """
    sites = []
    files = [{"as": "index.html", "path": str(VIEW)}, {"as": LIBRARY_FILE, "path": str(library / LIBRARY_FILE)}]
    for source in sorted(library.glob("*/profile.json")):
        try:
            profile = json.loads(source.read_text(encoding="utf-8"))
            domain, summary = profile["domain"], profile["summary"]
            picture = source.with_name(SCREENSHOT_FILE)
            galleries = sorted(source.parent.glob(GALLERY_FILE.format("*")), key=lambda file: int(file.stem.rpartition("-")[2]))
            entry = {
                "domain": domain,
                "slug": domain.replace(".", "-"),
                "file": f"profiles/{domain}.json",
                "image": f"profiles/{domain}.jpg" if picture.is_file() else "",
                "thumbnails": f"profiles/{domain}.thumbnails.json" if source.with_name(THUMBNAIL_FILE).is_file() else "",
                "galleries": [f"profiles/{domain}.{file.name}" for file in galleries],  # a product's gallery number is a place in this list
                "generated_at": profile["generated_at"],
                "technologies": summary["technologies"],
                "categories": summary["categories"],
                # every technology with its category: what the page searches, compares and colors a site's card by
                "stack": sorted(({"name": t["name"], "category": t["categories"][0]} for t in profile["technologies"]), key=lambda t: t["name"].lower()),
                "store": _store_figures(profile["commerce"]),
                "pages_read": summary["pages_read"],
                "built_on": built_on(profile),
            }
        except (OSError, json.JSONDecodeError, KeyError, TypeError, IndexError) as error:
            raise RuntimeError(f"{source} is not a profile this version can list ({type(error).__name__}: {error}). Profile that site again or remove its folder.") from error
        sites.append(entry)
        files.append({"as": entry["file"], "path": str(source)})
        if entry["image"]:
            files.append({"as": entry["image"], "path": str(picture)})
        if entry["thumbnails"]:
            files.append({"as": entry["thumbnails"], "path": str(source.with_name(THUMBNAIL_FILE))})
        files += [{"as": served, "path": str(file)} for served, file in zip(entry["galleries"], galleries)]
    index = library / LIBRARY_FILE
    index.write_text(json.dumps({"sites": sites}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return index, files
