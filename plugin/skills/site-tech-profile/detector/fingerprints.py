"""The open fingerprint set: where it comes from, which commit is pinned, and how it is cached.

The set is downloaded at run time and never stored in this project. It is licensed GPL-3.0 by
its authors (enthec/webappanalyzer, the continuation of Wappalyzer's list).
"""

from __future__ import annotations

import datetime
import json
import os
import shutil
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

LOCK_FILE = Path(__file__).with_name("fingerprints.lock.json")
RULES_FILE = Path(__file__).with_name("rules.json")
TECHNOLOGY_FILES = ["_", *"abcdefghijklmnopqrstuvwxyz"]
USER_AGENT = "site-tech-profile"
TIMEOUT_SECONDS = 30

# Fields of a technology that hold patterns. Our own rules may add to these on a technology
# the open set already has; every other field of an existing technology stays as the set has it.
LIST_FIELDS = ("html", "text", "css", "robots", "url", "xhr", "scriptSrc", "scripts", "implies", "excludes")
MAP_FIELDS = ("cookies", "headers", "meta", "js", "probe")


class FingerprintError(RuntimeError):
    """The fingerprint set could not be read or downloaded."""


@dataclass(frozen=True)
class FingerprintSet:
    technologies: dict[str, dict]
    categories: dict[int, str]
    repository: str
    commit: str
    own_rules: dict


def cache_root() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "site-tech-profile" / "fingerprints"


def read_lock() -> dict:
    try:
        lock = json.loads(LOCK_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise FingerprintError(f"Cannot read the fingerprint pin at {LOCK_FILE}: {error}") from error
    for key in ("repository", "commit"):
        if not isinstance(lock.get(key), str) or not lock[key]:
            raise FingerprintError(f"The fingerprint pin at {LOCK_FILE} has no '{key}'.")
    return lock


def _fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            return response.read()
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise FingerprintError(f"Could not download {url}: {error}") from error


def _download(repository: str, commit: str, target: Path) -> None:
    """Download every file of the set at one commit, then move it into place in one step."""
    base = f"https://raw.githubusercontent.com/{repository}/{commit}/src"
    names = [f"technologies/{letter}.json" for letter in TECHNOLOGY_FILES] + ["categories.json"]
    target.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix="download-", dir=target.parent))
    try:
        for name in names:
            body = _fetch(f"{base}/{name}")
            try:
                json.loads(body)
            except json.JSONDecodeError as error:
                raise FingerprintError(f"{base}/{name} is not valid JSON: {error}") from error
            destination = staging / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(body)
        try:
            staging.rename(target)
        except OSError:
            if not target.is_dir():  # another run did not get there first
                raise
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def merge_own_rules(technologies: dict[str, dict], own: dict[str, dict]) -> None:
    """Add our own rules. A name the open set already has gains our patterns and keeps the rest."""
    known = {name.lower(): name for name in technologies}
    for name, rule in own.items():
        existing = technologies.get(known.get(name.lower(), name))
        if existing is None:
            technologies[name] = rule
            known[name.lower()] = name
            continue
        for field in LIST_FIELDS:
            if field in rule:
                current = existing.get(field, [])
                current = [current] if isinstance(current, str) else list(current)
                existing[field] = current + [p for p in rule[field] if p not in current]
        for field in MAP_FIELDS:
            if field in rule:
                existing[field] = {**rule[field], **existing.get(field, {})}
        if "dns" in rule:
            merged = {kind: list(patterns) for kind, patterns in existing.get("dns", {}).items()}
            for kind, patterns in rule["dns"].items():
                bucket = merged.setdefault(kind, [])
                bucket.extend(p for p in patterns if p not in bucket)
            existing["dns"] = merged


def read_own_rules() -> dict:
    try:
        return json.loads(RULES_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise FingerprintError(f"Cannot read our own rules at {RULES_FILE}: {error}") from error


def load() -> FingerprintSet:
    """Return the pinned fingerprint set with our own rules merged in, downloading it if needed."""
    lock = read_lock()
    folder = cache_root() / lock["commit"]
    if not folder.is_dir():
        _download(lock["repository"], lock["commit"], folder)
    technologies: dict[str, dict] = {}
    try:
        for letter in TECHNOLOGY_FILES:
            technologies.update(json.loads((folder / "technologies" / f"{letter}.json").read_text(encoding="utf-8")))
        raw_categories = json.loads((folder / "categories.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise FingerprintError(
            f"The cached fingerprint set at {folder} is damaged ({error}). Delete that folder and run again."
        ) from error
    own = read_own_rules()
    merge_own_rules(technologies, own.get("technologies", {}))
    for name in own.get("suppressed", {}):  # rules of the open set known to misfire, each with its reason
        technologies.pop(name, None)
    categories = {int(key): value["name"] for key, value in raw_categories.items()}
    return FingerprintSet(technologies, categories, lock["repository"], lock["commit"], own)


def refresh() -> dict:
    """Move the pin to the newest commit of the set and download it. Returns the new pin."""
    lock = read_lock()
    repository = lock["repository"]
    reply = _fetch(f"https://api.github.com/repos/{repository}/commits/main")
    try:
        commit = json.loads(reply)["sha"]
    except (json.JSONDecodeError, KeyError, TypeError) as error:
        raise FingerprintError(f"GitHub did not name a newest commit for {repository}.") from error
    folder = cache_root() / commit
    if not folder.is_dir():
        _download(repository, commit, folder)
    new_lock = {"repository": repository, "commit": commit, "pinned_on": datetime.date.today().isoformat()}
    LOCK_FILE.write_text(json.dumps(new_lock, indent=2) + "\n", encoding="utf-8")
    return new_lock
