"""Contacts: how a site says its business can be reached.

Read from the pages already visited: email and phone links, email addresses in the text,
links to the site's accounts on social networks, and the organization a page describes for
search engines. Only what the site publishes is kept, each with the page it was found on.
"""

from __future__ import annotations

import html
import re
import urllib.parse

from . import structured
from .evidence import Site

LINK = re.compile(r"""\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.I)
EMAIL = re.compile(r"(?<![\w.+-])[a-z0-9][a-z0-9._%+-]{0,63}@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w-])", re.I)
NOT_A_MAILBOX = re.compile(r"\.(?:png|jpe?g|gif|webp|svg|avif|css|js)$|@(?:[\w.-]*\.)?(?:sentry\.io|wixpress\.com|example\.(?:com|org|net))$|^(?:your|name|email|user|you)@", re.I)
ORGANIZATIONS = {"Organization", "Corporation", "LocalBusiness", "Store", "OnlineStore", "OnlineBusiness", "Brand", "NGO", "EducationalOrganization", "MedicalOrganization", "Restaurant", "Hotel"}
NETWORKS = {  # host, without www. -> the network's name
    "instagram.com": "Instagram", "facebook.com": "Facebook", "x.com": "X", "twitter.com": "X", "linkedin.com": "LinkedIn",
    "youtube.com": "YouTube", "tiktok.com": "TikTok", "pinterest.com": "Pinterest", "threads.net": "Threads", "threads.com": "Threads",
    "github.com": "GitHub", "discord.gg": "Discord", "discord.com": "Discord", "reddit.com": "Reddit", "wa.me": "WhatsApp",
    "t.me": "Telegram", "bsky.app": "Bluesky", "twitch.tv": "Twitch", "snapchat.com": "Snapchat", "vimeo.com": "Vimeo",
}
NOT_AN_ACCOUNT = re.compile(r"^/?$|/(?:share|sharer|intent|hashtag|login|signup|dialog|plugins|policies|privacy|help|legal|tr|watch|embed|pin/create)(?:[/.?]|$)", re.I)
MAX_ACCOUNT_FOLDERS = 2  # an account's address is short, /name or /company/name; a longer one is a post, a file or a channel
MAX_OF_A_KIND = 25
ADDRESS_PARTS = ("streetAddress", "addressLocality", "addressRegion", "postalCode", "addressCountry")


def _email(text: str) -> str:
    found = EMAIL.fullmatch(text.strip())
    return "" if not found or NOT_A_MAILBOX.search(text.strip()) else text.strip().lower()


def _phone(text: str) -> str:
    """A phone number as the site wrote it, when it has enough digits to be one."""
    number = " ".join(urllib.parse.unquote(text).split())
    return number if 7 <= sum(character.isdigit() for character in number) <= 15 and re.fullmatch(r"[+\d][\d\s().-]*(?:\s?(?:x|ext\.?)\s?\d+)?", number, re.I) else ""


def _account(address: str, own_host: str) -> tuple[str, str] | None:
    """The network and address of a link to an account on a social network; None for a share button, a post, a policy page or the site itself."""
    parts = urllib.parse.urlsplit(address)
    host = (parts.hostname or "").removeprefix("www.").removeprefix("m.")
    if parts.scheme != "https" or host not in NETWORKS or host == own_host or NOT_AN_ACCOUNT.search(parts.path) or len([folder for folder in parts.path.split("/") if folder]) > MAX_ACCOUNT_FOLDERS:
        return None
    return NETWORKS[host], urllib.parse.urlunsplit(("https", parts.netloc, parts.path.rstrip("/"), "", ""))


def _postal(value: object) -> str:
    if isinstance(value, str):
        return " ".join(value.split())
    if not isinstance(value, dict):
        return ""
    return ", ".join(part for key in ADDRESS_PARTS if (part := structured.named(value.get(key))))


def contacts(site: Site) -> dict:
    """What the pages read say about reaching the business: its name, emails, phones, postal addresses and social accounts."""
    own_host = site.domain.removeprefix("www.")
    name = ""
    emails: dict[str, dict] = {}
    phones: dict[str, dict] = {}
    places: dict[str, dict] = {}
    social: dict[str, dict] = {}

    def email(text: object, page: str) -> None:
        if isinstance(text, str) and (address := _email(text.removeprefix("mailto:"))):
            emails.setdefault(address, {"address": address, "found_on": page})

    def phone(text: object, label: str, page: str) -> None:
        if isinstance(text, str) and (number := _phone(text)):
            phones.setdefault(re.sub(r"\D", "", number), {"number": number, "label": label, "found_on": page})

    def account(address: object) -> None:
        if isinstance(address, str) and (found := _account(address, own_host)):
            social.setdefault(found[0], {"network": found[0], "url": found[1]})

    for page in site.pages:
        if page.blocked:
            continue
        for double, single in LINK.findall(page.html):
            link = html.unescape(double or single).strip()
            scheme = link.partition(":")[0].lower()
            if scheme == "mailto":
                email(urllib.parse.unquote(link[7:].partition("?")[0]), page.url)
            elif scheme == "tel":
                phone(link[4:], "", page.url)
            elif scheme == "https":
                account(link)
        for address in EMAIL.findall(page.text):
            email(address, page.url)
        for thing in structured.things(page.html):
            if not structured.kinds(thing) & ORGANIZATIONS:
                continue
            name = name or structured.named(thing.get("name"))
            for text in structured.texts(thing.get("email")):
                email(text, page.url)
            for text in structured.texts(thing.get("telephone")):
                phone(text, "", page.url)
            points = thing.get("contactPoint")
            for point in points if isinstance(points, list) else [points]:
                if isinstance(point, dict):
                    label = structured.named(point.get("contactType"))
                    for text in structured.texts(point.get("telephone")):
                        phone(text, label, page.url)
                    for text in structured.texts(point.get("email")):
                        email(text, page.url)
            where = thing.get("address")
            for place in where if isinstance(where, list) else [where]:
                if postal := _postal(place):
                    places.setdefault(postal.lower(), {"address": postal, "found_on": page.url})
            for address in structured.texts(thing.get("sameAs")):
                account(address)
    return {
        "name": name,
        "emails": list(emails.values())[:MAX_OF_A_KIND],
        "phones": list(phones.values())[:MAX_OF_A_KIND],
        "addresses": list(places.values())[:MAX_OF_A_KIND],
        "social": sorted(social.values(), key=lambda found: found["network"]),
    }
