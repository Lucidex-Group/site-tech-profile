"""Commerce: what a store's platform publishes about the store and its catalog.

What can be read differs by platform, so a platform that publishes its catalog has its own
reader in READERS. Any other store is read from the product pages its sitemap lists, through
the product details each page publishes for search engines; that is a sample of the catalog,
not all of it. Only addresses a store serves to anyone are read; nothing here signs in or
gets past a refusal.
"""

from __future__ import annotations

import base64
import collections
import concurrent.futures
import gzip
import html
import io
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

from PIL import Image

from . import structured
from .collect import NETWORK_TIMEOUT_SECONDS, USER_AGENT

SHOPIFY_PAGE_SIZE = 250  # the most the platform returns in one page
SHOPIFY_MAX_PRODUCT_PAGES = 20
SHOPIFY_MAX_COLLECTION_PAGES = 4
MAX_RESPONSE_BYTES = 20_000_000
TOP_GROUPS = 8
THUMBNAIL_WIDTH = 120  # pixels; shown at 48, so it stays sharp on dense screens
MAX_THUMBNAILS = 600
GALLERY_WIDTH = 800  # pixels; the larger copies a product's gallery shows
GALLERY_PICTURES = 6  # the most pictures kept for one product
MAX_GALLERY_PICTURES = 1500  # the most kept for one store
GALLERY_FILE_BYTES = 3_000_000  # a gallery file is closed once it holds about this much
MAX_PICTURE_BYTES = 600_000  # the most one saved picture may weigh
MAX_ORIGINAL_BYTES = 8_000_000  # the most a picture may weigh as the store serves it, before it is made smaller
RESIZING_HOSTS = ("cdn.shopify.com",)  # image hosts that return a picture at the width asked for in its address
MAX_SITEMAPS = 30
MAX_SITEMAP_BYTES = 30_000_000
MAX_PAGE_BYTES = 4_000_000
SITEMAP_PROBES = 3  # pages read from a sitemap to learn whether it lists products
SAMPLED_PRODUCTS = 200  # the most product pages read from one store
PAGE_WORKERS = 4
PATH_WORDS = {"p", "pd", "dp", "product", "products", "item", "items", "shop", "store", "catalog"}  # folders of a product address that say nothing about the product
PICTURE_WORKERS = 8
PICTURE_TYPES = {"image/jpeg", "image/png", "image/webp", "image/gif", "image/avif"}

Fetch = Callable[[str], object]
FetchText = Callable[[str, int], str]
FetchImage = Callable[[str], tuple[str, bytes]]


class Unreadable(Exception):
    """An address did not answer with the JSON it was asked for."""


def _get(url: str, accept: str, limit: int) -> tuple[str, bytes]:
    """The content type and body of an address, refusing a body over `limit` bytes."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": accept})
    try:
        with urllib.request.urlopen(request, timeout=NETWORK_TIMEOUT_SECONDS) as response:
            kind = response.headers.get_content_type()
            body = response.read(limit + 1)
    except urllib.error.HTTPError as error:
        raise Unreadable(f"HTTP {error.code}") from error
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise Unreadable(str(getattr(error, "reason", error))) from error
    if len(body) > limit:
        raise Unreadable("the answer was too large")
    return kind, body


def get_json(url: str) -> object:
    try:
        return json.loads(_get(url, "application/json", MAX_RESPONSE_BYTES)[1])
    except ValueError as error:
        raise Unreadable("the answer was not JSON") from error


def get_image(url: str) -> tuple[str, bytes]:
    return _get(url, "image/jpeg,image/png,image/webp", MAX_ORIGINAL_BYTES)


def get_text(url: str, limit: int) -> str:
    """A page or sitemap as text; a gzipped sitemap is unpacked."""
    body = _get(url, "text/html,application/xml,text/plain", limit)[1]
    if body[:2] == b"\x1f\x8b":
        try:
            body = gzip.decompress(body)
        except (OSError, EOFError) as error:
            raise Unreadable("the answer could not be unpacked") from error
    return body.decode("utf-8", errors="replace")


def _entry(platform: str) -> dict:
    # method: how the catalog was read, as words that finish "Read from ..."
    return {"platform": platform, "source": "", "method": "", "store": {}, "summary": {}, "collections": [], "products": [], "notes": []}


def _store(**known: object) -> dict:
    """What is known about a store; a reader fills in what its platform states."""
    return {"name": "", "description": "", "city": "", "province": "", "country": "", "currency": "", "shopify_domain": "", "ships_to_countries": None} | known


def _price(value: object) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _tags(value: object) -> list[str]:
    """Tags come as a list, or on some stores as one comma-separated string."""
    items = value.split(",") if isinstance(value, str) else value if isinstance(value, list) else []
    return [tag.strip() for tag in items if isinstance(tag, str) and tag.strip()]


def _paged(fetch: Fetch, url: str, key: str, max_pages: int) -> tuple[list[dict], bool]:
    """Every item of a paged Shopify list, and whether the page limit cut it short."""
    items: list[dict] = []
    for page in range(1, max_pages + 1):
        answer = fetch(f"{url}?limit={SHOPIFY_PAGE_SIZE}&page={page}")
        batch = answer.get(key) if isinstance(answer, dict) else None
        if not isinstance(batch, list):
            raise Unreadable(f"the answer had no list of {key}")
        items += [item for item in batch if isinstance(item, dict)]
        if len(batch) < SHOPIFY_PAGE_SIZE:
            return items, False
    return items, True


def _shopify_product(raw: dict, origin: str) -> dict:
    variants = [v for v in raw.get("variants") or [] if isinstance(v, dict)]
    prices = [p for p in (_price(v.get("price")) for v in variants) if p is not None]
    stock = [v["available"] for v in variants if isinstance(v.get("available"), bool)]
    images = [i for i in raw.get("images") or [] if isinstance(i, dict)]
    handle = str(raw.get("handle") or "")
    return {
        "title": str(raw.get("title") or ""),
        "handle": handle,
        "url": f"{origin}/products/{handle}" if handle else "",
        "vendor": str(raw.get("vendor") or ""),
        "type": str(raw.get("product_type") or ""),
        "tags": _tags(raw.get("tags")),
        "price_min": min(prices) if prices else None,
        "price_max": max(prices) if prices else None,
        "variants": len(variants),
        "available": any(stock) if stock else None,  # None: the store does not say
        "images": [src for image in images if (src := str(image.get("src") or ""))],
        "thumbnail": "",  # the name of the small copy, once save_thumbnails has made one
        "gallery": None,  # the number of the gallery file holding the larger copies, once save_gallery has made them
        "pictures": [],  # the names of those larger copies, in the store's order
        "published_at": str(raw.get("published_at") or ""),
        "updated_at": str(raw.get("updated_at") or ""),
    }


def _top(values: list[str]) -> list[dict]:
    counted = collections.Counter(value for value in values if value)
    return [{"name": name, "products": count} for name, count in counted.most_common(TOP_GROUPS)]


def summarise(products: list[dict], listed: int | None = None) -> dict:
    """Figures over the products read. `listed` is how many the store lists, when more than were read."""
    lows = [p["price_min"] for p in products if p["price_min"] is not None]
    highs = [p["price_max"] for p in products if p["price_max"] is not None]
    return {
        "products": len(products),
        "listed": len(products) if listed is None else listed,
        "variants": sum(p["variants"] for p in products),
        "available": sum(1 for p in products if p["available"]),
        "availability_known": sum(1 for p in products if p["available"] is not None),
        "price_min": min(lows) if lows else None,
        "price_max": max(highs) if highs else None,
        "newest": max((p["published_at"] for p in products if p["published_at"]), default=""),
        "vendors": _top([p["vendor"] for p in products]),
        "types": _top([p["type"] for p in products]),
    }


def read_shopify(hosts: list[str], fetch: Fetch = get_json) -> dict:
    """Read a Shopify store's published catalog from the first of `hosts` that serves it.

    A store with its own front end often serves these addresses only on its myshopify.com
    name, so that name is tried before the public one.
    """
    entry = _entry("Shopify")
    failures: list[str] = []
    for host in hosts:
        origin = f"https://{host}"
        try:
            products, cut_short = _paged(fetch, f"{origin}/products.json", "products", SHOPIFY_MAX_PRODUCT_PAGES)
        except Unreadable as error:
            failures.append(f"{host} ({error})")
            continue
        entry["source"], entry["method"] = origin, "the catalog Shopify publishes to any visitor"
        entry["products"] = [_shopify_product(raw, origin) for raw in products]
        if cut_short:
            entry["notes"].append(f"The catalog is longer than the {len(products)} products read; the rest were left out.")
        try:
            listed, _ = _paged(fetch, f"{origin}/collections.json", "collections", SHOPIFY_MAX_COLLECTION_PAGES)
            entry["collections"] = [
                {"title": str(c.get("title") or ""), "handle": str(c.get("handle") or ""), "products": c.get("products_count") if isinstance(c.get("products_count"), int) else None}
                for c in listed
            ]
        except Unreadable as error:
            entry["notes"].append(f"The store's collections could not be read: {error}.")
        try:
            meta = fetch(f"{origin}/meta.json")
            if not isinstance(meta, dict):
                raise Unreadable("the answer was not a store description")
            entry["store"] = _store(
                name=str(meta.get("name") or ""),
                description=str(meta.get("description") or ""),
                city=str(meta.get("city") or ""),
                province=str(meta.get("province") or ""),
                country=str(meta.get("country") or ""),
                currency=str(meta.get("currency") or ""),
                shopify_domain=str(meta.get("myshopify_domain") or ""),
                ships_to_countries=len(meta["ships_to_countries"]) if isinstance(meta.get("ships_to_countries"), list) else None,
            )
        except Unreadable as error:
            entry["notes"].append(f"The store's description could not be read: {error}.")
        entry["summary"] = summarise(entry["products"])
        return entry
    entry["notes"].append("The store's catalog could not be read: " + "; ".join(failures) + ".")
    return entry


def _sized(image: str, width: int) -> str | None:
    """The address to fetch a product image from: at `width` pixels where its host resizes on request, else as it is."""
    parts = urllib.parse.urlsplit(image)
    if parts.scheme != "https" or not parts.netloc:
        return None
    if parts.hostname not in RESIZING_HOSTS:
        return image
    query = [(key, value) for key, value in urllib.parse.parse_qsl(parts.query) if key not in ("width", "height")]
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query + [("width", str(width))])))


def _fitted(kind: str, body: bytes, width: int) -> tuple[str, bytes]:
    """A picture no wider than `width`: made smaller here when its host served it larger, else as it came."""
    try:
        with Image.open(io.BytesIO(body)) as picture:
            if picture.width <= width:
                return kind, body
            picture = picture.convert("RGBA" if picture.mode in ("RGBA", "LA", "P") else "RGB")
            picture.thumbnail((width, width * 4))
            smaller = io.BytesIO()
            picture.save(smaller, "WEBP", quality=82)
            return "image/webp", smaller.getvalue()
    except (OSError, ValueError, Image.DecompressionBombError):
        return kind, body  # not a picture this can read: kept as it came, and dropped below if it is too heavy


def _data_urls(addresses: list[str], width: int, fetch: FetchImage) -> list[str | None]:
    """Each address's picture as a data URL no wider than `width`, in order; None where it could not be read, is not a picture or is too heavy."""

    def read(address: str) -> str | None:
        try:
            kind, body = fetch(address)
        except Unreadable:
            return None
        if kind not in PICTURE_TYPES or not body:
            return None
        kind, body = _fitted(kind, body, width)
        return f"data:{kind};base64,{base64.b64encode(body).decode('ascii')}" if len(body) <= MAX_PICTURE_BYTES else None

    with concurrent.futures.ThreadPoolExecutor(max_workers=PICTURE_WORKERS) as pool:
        return list(pool.map(read, addresses))


def _write_pictures(file: Path, pictures: dict[str, str]) -> None:
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps(pictures), encoding="utf-8")


def save_thumbnails(entry: dict | None, file: Path, fetch: FetchImage = get_image) -> None:
    """Save a small copy of each product's first picture into one file and name it in the product.

    The library page cannot load pictures from another host, so it shows these copies. They
    go into one JSON file, {name: data URL}, so that a store's pictures are one file to
    publish however many products it has. The file is removed when there is nothing to hold.
    """
    file.unlink(missing_ok=True)
    if not entry:
        return
    wanted = [(product, address) for product in entry["products"] if (address := _sized(next(iter(product["images"]), ""), THUMBNAIL_WIDTH))]
    if len(wanted) > MAX_THUMBNAILS:
        entry["notes"].append(f"Pictures were saved for the first {MAX_THUMBNAILS} products only.")
        wanted = wanted[:MAX_THUMBNAILS]
    saved: dict[str, str] = {}
    for number, ((product, _), picture) in enumerate(zip(wanted, _data_urls([address for _, address in wanted], THUMBNAIL_WIDTH, fetch))):
        if picture:
            product["thumbnail"] = f"p{number}"
            saved[product["thumbnail"]] = picture
    if len(saved) < len(wanted):
        entry["notes"].append(f"The pictures of {len(wanted) - len(saved)} products could not be saved.")
    if saved:
        _write_pictures(file, saved)


def save_gallery(entry: dict | None, folder: Path, pattern: str, fetch: FetchImage = get_image) -> None:
    """Save larger copies of each product's pictures, for the gallery a product opens into.

    They go into numbered files named by `pattern`, each {name: data URL} and each closed
    once it holds about GALLERY_FILE_BYTES, so the page fetches only the file of the product
    being looked at. A product names its file's number and its pictures. Files of an earlier
    run are removed first.
    """
    for old in folder.glob(pattern.format("*")):
        old.unlink()
    if not entry:
        return
    wanted: list[tuple[dict, list[str]]] = []
    total = 0
    for product in entry["products"]:
        addresses = [address for image in product["images"][:GALLERY_PICTURES] if (address := _sized(image, GALLERY_WIDTH))]
        if total + len(addresses) > MAX_GALLERY_PICTURES:
            entry["notes"].append(f"Gallery pictures were saved for the first {len(wanted)} products only.")
            break
        total += len(addresses)
        wanted.append((product, addresses))
    pictures = iter(_data_urls([address for _, addresses in wanted for address in addresses], GALLERY_WIDTH, fetch))
    files: list[dict[str, str]] = [{}]
    held = saved = 0
    for number, (product, addresses) in enumerate(wanted):
        found = {f"p{number}-{place}": picture for place in range(len(addresses)) if (picture := next(pictures))}
        if not found:
            continue
        weight = sum(len(picture) for picture in found.values())
        if files[-1] and held + weight > GALLERY_FILE_BYTES:
            files.append({})
            held = 0
        files[-1].update(found)
        held += weight
        saved += len(found)
        product["gallery"], product["pictures"] = len(files) - 1, list(found)
    if saved < total:
        entry["notes"].append(f"{total - saved} gallery pictures could not be saved.")
    for number, file in enumerate(files):
        if file:
            _write_pictures(folder / pattern.format(number), file)


# -- any other store: the product pages its sitemap lists -----------------------------------

LOCATION = re.compile(r"<loc>\s*(?:<!\[CDATA\[)?\s*(.*?)\s*(?:\]\]>)?\s*</loc>", re.S | re.I)
PRODUCT_KINDS = {"Product", "ProductGroup"}
IN_STOCK = {"instock", "onlineonly", "limitedavailability", "instoreonly", "preorder", "presale", "backorder"}
NOT_IN_STOCK = {"outofstock", "soldout", "discontinued"}


def _spread(items: list, count: int) -> list:
    """`count` of the items, taken evenly from first to last."""
    if len(items) <= count:
        return list(items)
    return [items[place * (len(items) - 1) // (count - 1)] for place in range(count)] if count > 1 else items[:count]


def sitemap_lists(origin: str, fetch: FetchText) -> list[tuple[str, list[str]]]:
    """Each sitemap of a store with the pages of the store it lists, those named like product lists first.

    The sitemaps are the ones robots.txt names, or /sitemap.xml, followed through their indexes.
    """
    try:
        robots = fetch(f"{origin}/robots.txt", MAX_PAGE_BYTES)
    except Unreadable:
        robots = ""
    waiting = [line.split(":", 1)[1].strip() for line in robots.splitlines() if line.lower().startswith("sitemap:")] or [f"{origin}/sitemap.xml"]
    host = urllib.parse.urlsplit(origin).hostname
    seen: set[str] = set()
    lists: list[tuple[str, list[str]]] = []
    while waiting and len(seen) < MAX_SITEMAPS:
        address = waiting.pop(0)
        if address in seen or urllib.parse.urlsplit(address).scheme != "https":
            continue
        seen.add(address)
        try:
            text = fetch(address, MAX_SITEMAP_BYTES)
        except Unreadable:
            continue
        named = [html.unescape(found) for found in LOCATION.findall(text)]
        if "<sitemapindex" in text[:2000].lower():
            waiting += named
        else:
            pages = [page for page in dict.fromkeys(named) if urllib.parse.urlsplit(page).hostname == host]
            if pages:
                lists.append((address, pages))
    return sorted(lists, key=lambda found: "product" not in found[0].lower())


def _addresses(value: object) -> list[str]:
    """Picture addresses given as text, as a thing with a url, or as a list of either."""
    items = value if isinstance(value, list) else [value]
    found = [str(item.get("url") or item.get("contentUrl") or "") if isinstance(item, dict) else item if isinstance(item, str) else "" for item in items]
    return list(dict.fromkeys(address for address in found if address))


def _offers(thing: dict) -> list[dict]:
    """The offers of a product and of its variants."""
    offers = thing.get("offers")
    found = [offer for offer in (offers if isinstance(offers, list) else [offers]) if isinstance(offer, dict)]
    variants = thing.get("hasVariant")
    for variant in variants if isinstance(variants, list) else []:
        if isinstance(variant, dict):
            found += _offers(variant)
    return found


def _folder_name(address: str) -> str:
    """ "/p/laser-printers/MFCL8930CDW" -> "Laser printers": the folder a product's address sits in, when it has one."""
    folders = [part for part in urllib.parse.urlsplit(address).path.split("/")[:-1] if part and part.lower() not in PATH_WORDS]
    return folders[-1].replace("-", " ").replace("_", " ").capitalize() if folders else ""


def product_on_page(page: str, address: str) -> tuple[dict, str] | None:
    """The product a page describes for search engines, in this tool's product shape, with its currency."""
    thing = next((t for t in structured.things(page) if structured.kinds(t) & PRODUCT_KINDS and structured.named(t.get("name"))), None)
    if not thing:
        return None
    offers = _offers(thing)
    prices = [p for offer in offers for p in (_price(offer.get(key)) for key in ("price", "lowPrice", "highPrice")) if p is not None]
    stock = [str(offer.get("availability") or "").rpartition("/")[2].lower() for offer in offers]
    known = [state in IN_STOCK for state in stock if state in IN_STOCK | NOT_IN_STOCK]
    trail = thing.get("breadcrumb")
    steps = [structured.named(step) or structured.named(step.get("item")) for step in (trail.get("itemListElement") if isinstance(trail, dict) else None) or [] if isinstance(step, dict)]
    category = thing.get("category")
    kind = (category if isinstance(category, str) else structured.named(category)) or (steps[-2] if len(steps) > 2 else "") or _folder_name(address)
    product = {
        "title": structured.named(thing.get("name")),
        "handle": str(thing.get("sku") or thing.get("productGroupID") or thing.get("mpn") or ""),
        "url": address,
        "vendor": structured.named(thing.get("brand")),
        "type": kind.rpartition(">")[2].strip(),
        "tags": [],
        "price_min": min(prices) if prices else None,
        "price_max": max(prices) if prices else None,
        "variants": max(len(offers), 1),
        "available": any(known) if known else None,
        "images": _addresses(thing.get("image")),
        "thumbnail": "",
        "gallery": None,
        "pictures": [],
        "published_at": "",
        "updated_at": "",
    }
    return product, next((str(offer["priceCurrency"]) for offer in offers if offer.get("priceCurrency")), "")


def read_product_pages(platform: str, domain: str, fetch: FetchText = get_text) -> dict:
    """Read a sample of a store's catalog from the product pages its sitemap lists.

    A sitemap counts as a list of products when a few of its pages, taken evenly, describe a
    product. Up to SAMPLED_PRODUCTS pages are then read, spread evenly through those lists, so
    the result describes a sample when the store lists more.
    """
    entry = _entry(platform)
    origin = f"https://{domain}"
    read: dict[str, tuple[dict, str] | None] = {}

    def products(pages: list[str]) -> list[tuple[dict, str]]:
        def one(address: str) -> tuple[dict, str] | None:
            try:
                return product_on_page(fetch(address, MAX_PAGE_BYTES), address)
            except Unreadable:
                return None

        fresh = [address for address in pages if address not in read]
        with concurrent.futures.ThreadPoolExecutor(max_workers=PAGE_WORKERS) as pool:
            read.update(zip(fresh, pool.map(one, fresh)))
        return [found for address in pages if (found := read[address])]

    lists = sitemap_lists(origin, fetch)
    if not lists:
        entry["notes"].append(f"{platform} was recognised, but the store publishes no sitemap this tool could read, so its product pages could not be found.")
        return entry
    listed = [page for _, pages in lists if products(_spread(pages, SITEMAP_PROBES)) for page in pages]
    listed = list(dict.fromkeys(listed))
    found = products(_spread(listed, SAMPLED_PRODUCTS))
    if not found:
        entry["notes"].append(f"{platform} was recognised, but no page in the store's sitemap describes a product for search engines, so no catalog was read.")
        return entry
    entry["source"], entry["method"] = origin, "the product pages the store lists in its sitemap, through the details each publishes for search engines"
    entry["products"] = [product for product, _ in found]
    currencies = collections.Counter(currency for _, currency in found if currency)
    entry["store"] = _store(currency=currencies.most_common(1)[0][0] if currencies else "")
    entry["summary"] = summarise(entry["products"], len(listed))
    if len(listed) > len(found):
        entry["notes"].append(f"The store lists {len(listed):,} product pages. {len(found)} were read, spread evenly through the list, so the figures here describe a sample of the catalog.")
    return entry


def shopify_hosts(domain: str, identifiers: list[dict]) -> list[str]:
    stores = [i["value"] for i in identifiers if i["name"] == "Shopify store"]
    return list(dict.fromkeys(stores + [domain]))


READERS: dict[str, Callable[[str, list[dict]], dict]] = {
    "Shopify": lambda domain, identifiers: read_shopify(shopify_hosts(domain, identifiers)),
}


def collect(platform: str | None, domain: str, identifiers: list[dict], fetch_text: FetchText = get_text) -> dict | None:
    """The commerce entry of a profile; None when the site runs no commerce platform.

    A platform with a reader of its own is read through it; any other store is read from its product pages.
    """
    if not platform:
        return None
    reader = READERS.get(platform)
    return reader(domain, identifiers) if reader else read_product_pages(platform, domain, fetch_text)
