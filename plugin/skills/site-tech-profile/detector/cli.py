"""Command line: profile one domain, or move the fingerprint pin to the newest commit."""

from __future__ import annotations

import json
import argparse
import re
import sys
import urllib.parse
from pathlib import Path

from . import commerce, fingerprints, report
from .collect import CollectionError, collect, to_stderr
from .match import Engine

HOSTNAME = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")


def normalise_domain(text: str) -> str:
    """Accept "example.com", "https://example.com/path" and the like; return the bare host name."""
    text = text.strip()
    host = urllib.parse.urlsplit(text if "//" in text else f"//{text}").hostname or ""
    try:
        host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        host = ""
    if not HOSTNAME.match(host):
        raise ValueError(f"'{text}' is not a domain name such as example.com.")
    return host


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="site-tech-profile", description="Work out what a website runs by visiting it.")
    parser.add_argument("domain", nargs="?", help="the site to profile, such as example.com")
    parser.add_argument("--library", type=Path, default=Path("site-tech-profiles"), help="the library folder: each site gets a folder in it, and library.json lists them (default: site-tech-profiles under the current folder)")
    parser.add_argument("--pages", type=int, default=5, help="how many pages to read, the home page included (default 5)")
    parser.add_argument("--no-certificate-log", action="store_true", help="do not ask crt.sh for subdomains")
    parser.add_argument("--refresh-fingerprints", action="store_true", help="move the fingerprint pin to the newest commit and stop")
    arguments = parser.parse_args(argv)

    try:
        if arguments.refresh_fingerprints:
            pin = fingerprints.refresh()
            print(f"Fingerprints pinned to {pin['repository']} at {pin['commit']}.")
            return 0
        if not arguments.domain:
            parser.error("give a domain, such as example.com")
        if not 1 <= arguments.pages <= 20:
            parser.error("--pages must be between 1 and 20")
        domain = normalise_domain(arguments.domain)
        fingerprint_set = fingerprints.load()
        engine = Engine(fingerprint_set.technologies, fingerprint_set.categories)
        site = collect(domain, engine.browser_queries(), engine.probe_paths(), arguments.pages, not arguments.no_certificate_log, to_stderr)
        to_stderr("Matching evidence to technologies")
        detections = engine.detect(site)
        profile = report.build_profile(site, detections, engine, fingerprint_set)
        platform = report.best_in_category(profile, report.COMMERCE_CATEGORY)
        if platform:
            to_stderr(f"Reading what {platform} publishes about the store")
        profile["commerce"] = commerce.collect(platform, domain, profile["identifiers"])
        library = arguments.library.resolve()
        if profile["commerce"] and profile["commerce"]["products"]:
            to_stderr("Saving copies of the product pictures")
        commerce.save_thumbnails(profile["commerce"], library / domain / report.THUMBNAIL_FILE)
        commerce.save_gallery(profile["commerce"], library / domain, report.GALLERY_FILE)
        paths = report.write(profile, library / domain, site.screenshot)
        index, files = report.write_library(library)
    except (ValueError, RuntimeError, CollectionError, fingerprints.FingerprintError) as error:
        print(f"site-tech-profile: {error}", file=sys.stderr)
        return 1

    summary = profile["summary"]
    print(f"{domain}: {summary['technologies']} technologies in {summary['categories']} categories, {summary['pages_read']} pages read, {summary['pages_blocked']} not read.")
    store = profile["commerce"]
    if store:
        print(f"commerce: {store['platform']}, {len(store['products'])} products, {len(store['collections'])} collections" + (f", from {store['source']}" if store["source"] else ""))
    for note in profile["notes"] + (store["notes"] if store else []):
        print(f"note: {note}")
    for label, path in paths.items():
        print(f"{label}: {path}")
    print(f"library: {index} ({len(json.loads(index.read_text(encoding='utf-8'))['sites'])} sites, {len(files)} files)")
    print("artifact files, served path <- local file (the ones marked * changed in this run):")
    changed = {"library.json", f"profiles/{domain}.json", f"profiles/{domain}.jpg", f"profiles/{domain}.thumbnails.json"}
    for file in files:
        print(f"  {'*' if file['as'] in changed or file['as'].startswith(f'profiles/{domain}.gallery-') else ' '} {file['as']} <- {file['path']}")
    return 0 if summary["pages_read"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
