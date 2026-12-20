import json

import pytest

from detector import commerce, fingerprints, report
from detector.cli import normalise_domain
from detector.collect import _Browser, choose_pages
from detector.evidence import Page
from detector.fingerprints import FingerprintSet, merge_own_rules
from detector.match import Engine

from conftest import CATEGORIES


@pytest.mark.parametrize(
    "given, expected",
    [("example.com", "example.com"), ("https://Example.com/collections/all?x=1", "example.com"), (" www.example.co.uk. ", "www.example.co.uk"), ("bücher.example", "xn--bcher-kva.example")],
)
def test_domain_is_read_from_what_people_paste(given, expected):
    assert normalise_domain(given) == expected


@pytest.mark.parametrize("given", ["", "localhost", "not a domain", "10.0.0.1", "-bad.example", "a..example", "http://"])
def test_what_is_not_a_domain_is_refused(given):
    with pytest.raises(ValueError):
        normalise_domain(given)


def test_own_rules_extend_a_known_technology_and_add_new_ones():
    technologies = {"Shopify": {"cats": [6], "website": "https://shopify.com", "dns": {"TXT": ["a"]}, "headers": {"x-shopid": ""}, "scriptSrc": "cdn\\.shopify"}}
    own = {
        "shopify": {"cats": [1], "website": "elsewhere", "dns": {"TXT": ["a", "b"], "CNAME": ["c"]}, "headers": {"x-shopid": "changed", "x-new": ""}, "scriptSrc": ["extra"]},
        "Proofpoint": {"cats": [75], "dns": {"MX": ["pphosted"]}},
    }
    merge_own_rules(technologies, own)
    assert set(technologies) == {"Shopify", "Proofpoint"}
    shopify = technologies["Shopify"]
    assert shopify["cats"] == [6] and shopify["website"] == "https://shopify.com"
    assert shopify["dns"] == {"TXT": ["a", "b"], "CNAME": ["c"]}
    assert shopify["headers"] == {"x-shopid": "", "x-new": ""}
    assert shopify["scriptSrc"] == ["cdn\\.shopify", "extra"]


def test_own_rules_file_is_well_formed_and_compiles():
    own = fingerprints.read_own_rules()
    engine = Engine(own["technologies"], CATEGORIES)
    assert engine.uncompilable == []
    for name, rule in own["technologies"].items():
        assert rule.get("cats") and rule.get("website"), name
    import re

    for rule in own["identifiers"]:
        assert re.compile(rule["pattern"]).groups == 1, rule["name"]


def test_pin_names_a_repository_and_a_full_commit():
    lock = fingerprints.read_lock()
    assert lock["repository"].count("/") == 1 and len(lock["commit"]) == 40


def test_pages_of_different_kinds_are_chosen_from_the_same_site():
    links = [
        "https://shop.example/",
        "https://shop.example/#top",
        "https://www.shop.example/collections/all",
        "https://shop.example/products/keyboard?variant=2",
        "https://shop.example/products/mouse",
        "https://shop.example/cart",
        "https://shop.example/blogs/news",
        "https://shop.example/pages/about",
        "https://shop.example/account/logout",
        "https://shop.example/catalog.pdf",
        "https://other.example/products/x",
        "mailto:hello@shop.example",
        "https://shop.example/faq",
    ]
    # A contact page is read whenever the site links one, ahead of every other kind.
    assert choose_pages(links + ["https://shop.example/pages/contact-us"], "https://shop.example/", 2) == ["https://shop.example/pages/contact-us", "https://shop.example/products/keyboard"]
    chosen = choose_pages(links, "https://shop.example/", 4)
    assert chosen == [
        "https://shop.example/products/keyboard",
        "https://www.shop.example/collections/all",
        "https://shop.example/cart",
        "https://shop.example/blogs/news",
    ]
    assert choose_pages(links, "https://shop.example/", 0) == []
    assert "https://shop.example/faq" in choose_pages(links, "https://shop.example/", 7)


@pytest.mark.parametrize(
    "status, headers, title, text_length, blocked",
    [
        (200, {}, "Keyboards", 5000, False),
        (403, {"cf-mitigated": ["challenge"]}, "Just a moment...", 40, True),
        (403, {}, "Access denied", 100, True),
        (200, {}, "Verify you are human", 60, True),
        (503, {}, "Shop", 9000, False),
        (200, {}, "Our captcha guide", 9000, False),
    ],
)
def test_bot_checks_are_recognised(status, headers, title, text_length, blocked):
    reason = _Browser._blocked(Page(url="https://a.example/", status=status, headers=headers), {"title": title, "text": "x" * text_length})
    assert bool(reason) is blocked


def test_profile_is_written_as_data_and_as_a_report(site, tmp_path):
    own = {"identifiers": [{"name": "Google Tag Manager container", "pattern": "\\b(GTM-[A-Z0-9]{4,10})\\b"}], "verifications": {}}
    technologies = {
        "ShopKit": {"cats": [6], "website": "https://shopkit.example", "description": "A <shop> platform", "meta": {"generator": "ShopKit ([\\d.]+)\\;version:\\1"}, "implies": ["Node.js"]},
        "Node.js": {"cats": [27], "website": "https://nodejs.org"},
    }
    engine = Engine(technologies, CATEGORIES)
    fingerprint_set = FingerprintSet(technologies, CATEGORIES, "owner/set", "c" * 40, own)
    site.notes.append("Subdomains could not be read </script><script>alert(1)</script>")
    profile = report.build_profile(site, engine.detect(site), engine, fingerprint_set)
    paths = report.write(profile, tmp_path / "out")

    saved = json.loads(paths["json"].read_text())
    assert saved["summary"] == {"technologies": 2, "categories": 2, "pages_read": 2, "pages_blocked": 0}
    assert saved["identifiers"] == [{"name": "Google Tag Manager container", "value": "GTM-ABCD123", "page": "https://shop.example/"}]

    markdown = paths["markdown"].read_text()
    assert "| ShopKit | 4.2 | 100% | meta tag generator: ShopKit 4.2 |" in markdown
    assert "| Node.js |  | 100% | implied by ShopKit |" in markdown
    assert "policy quarantine" in markdown

    assert set(paths) == {"json", "markdown"}


def _profile(site, technologies):
    engine = Engine(technologies, CATEGORIES)
    return report.build_profile(site, engine.detect(site), engine, FingerprintSet(technologies, CATEGORIES, "owner/set", "c" * 40, {}))


def test_library_lists_every_profile_and_the_files_an_artifact_needs(site, tmp_path):
    technologies = {
        "ShopKit": {"cats": [6], "meta": {"generator": "ShopKit"}, "html": ["id=\"app\""], "implies": ["Node.js"]},
        "Cart marker": {"cats": [6], "text": ["welcome"]},
        "Node.js": {"cats": [1]},
        "Widget": {"cats": [59], "js": {"Widget.version": ""}},
        "EdgeNet": {"cats": [88], "headers": {"server": "cloudflare"}},
    }
    paths = report.write(_profile(site, technologies), tmp_path / "shop.example", b"\xff\xd8picture")
    assert paths["picture"].read_bytes() == b"\xff\xd8picture"
    site.domain = "a-b.example.co.uk"
    report.write(_profile(site, {}), tmp_path / "a-b.example.co.uk")

    index, files = report.write_library(tmp_path)
    sites = json.loads(index.read_text())["sites"]
    assert [s["domain"] for s in sites] == ["a-b.example.co.uk", "shop.example"]
    assert sites[1] == {
        "domain": "shop.example",
        "slug": "shop-example",
        "file": "profiles/shop.example.json",
        "image": "profiles/shop.example.jpg",
        "thumbnails": "",
        "galleries": [],
        "generated_at": sites[1]["generated_at"],
        "technologies": 5,
        "categories": 4,
        "stack": sites[1]["stack"],
        "store": None,
        "pages_read": 2,
        # One name per category, the one with the most evidence; libraries and hosting are left out.
        "built_on": ["ShopKit", "Node.js"],
    }
    assert sites[0]["slug"] == "a-b-example-co-uk" and sites[0]["built_on"] == [] and sites[0]["image"] == ""
    assert [f["as"] for f in files] == ["index.html", "library.json", "profiles/a-b.example.co.uk.json", "profiles/shop.example.json", "profiles/shop.example.jpg"]
    assert files[0]["path"] == str(report.VIEW) and files[4]["path"] == str(tmp_path / "shop.example" / "screenshot.jpg")

    # A later run that took no picture removes the old one, from disk and from the library.
    site.domain = "shop.example"
    report.write(_profile(site, technologies), tmp_path / "shop.example")
    assert not (tmp_path / "shop.example" / "screenshot.jpg").exists()
    assert json.loads(report.write_library(tmp_path)[0].read_text())["sites"][1]["image"] == ""


def test_library_of_nothing_is_an_empty_list(tmp_path):
    index, files = report.write_library(tmp_path)
    assert json.loads(index.read_text()) == {"sites": []} and len(files) == 2


def test_library_refuses_a_file_that_is_not_a_profile(tmp_path):
    (tmp_path / "old.example").mkdir()
    (tmp_path / "old.example" / "profile.json").write_text('{"domain": "old.example"}')
    with pytest.raises(RuntimeError, match="old.example/profile.json is not a profile"):
        report.write_library(tmp_path)


def test_library_page_reads_only_fields_the_data_carries(site, tmp_path):
    import re

    page = report.VIEW.read_text(encoding="utf-8")
    assert 'const LIBRARY_FILE = "library.json";' in page and "load(LIBRARY_FILE)" in page
    assert "__PROFILE_JSON__" not in page and "shop.example" not in page
    profile = _profile(site, {"ShopKit": {"cats": [6], "meta": {"generator": "ShopKit"}}})
    assert set(re.findall(r"\bP\.([a-z_]+)", page)) <= set(profile)
    report.write(profile, tmp_path / "shop.example")
    entry = json.loads(report.write_library(tmp_path)[0].read_text())["sites"][0]
    assert set(re.findall(r"\b(?:site|entry)\.([a-z_]+)", page)) <= set(entry)
    # A site's address in the page is its slug: letters, digits and hyphens only.
    assert re.fullmatch(r"[a-z0-9-]+", entry["slug"])


def test_suppressed_rules_each_give_a_reason():
    suppressed = fingerprints.read_own_rules()["suppressed"]
    assert suppressed and all(isinstance(reason, str) and len(reason) > 20 for reason in suppressed.values())


SHOPIFY_PRODUCT = {
    "title": "Creator Board",
    "handle": "creator-board",
    "vendor": "Work Louder",
    "product_type": "Keyboards",
    "tags": "new, modular ,",
    "published_at": "2026-11-02T10:00:00-05:00",
    "updated_at": "2026-12-01T10:00:00-05:00",
    "images": [{"src": "https://cdn.shopify.com/board.jpg"}],
    "variants": [{"price": "199.00", "available": True}, {"price": "249.50", "available": False}, {"price": "not a price"}],
}


def _shopify(answers):
    """A fetcher that answers from a dict of address -> JSON, and refuses anything else."""
    asked = []

    def fetch(url):
        asked.append(url)
        if url not in answers:
            raise commerce.Unreadable("HTTP 404")
        return answers[url]

    return fetch, asked


def test_shopify_catalog_is_read_from_the_first_host_that_serves_it():
    store = "https://shop.myshopify.com"
    fetch, asked = _shopify(
        {
            f"{store}/products.json?limit=250&page=1": {"products": [SHOPIFY_PRODUCT, {"title": "Sticker", "handle": "sticker", "variants": []}, "junk"]},
            f"{store}/collections.json?limit=250&page=1": {"collections": [{"title": "Boards", "handle": "boards", "products_count": 4}, {"title": "Odd", "handle": "odd", "products_count": "many"}]},
            f"{store}/meta.json": {"name": "Shop", "city": "Montréal", "country": "CA", "currency": "USD", "myshopify_domain": "shop.myshopify.com", "ships_to_countries": ["CA", "US"]},
        }
    )
    entry = commerce.read_shopify(["broken.example", "shop.myshopify.com", "never-asked.example"], fetch)
    assert asked[0] == "https://broken.example/products.json?limit=250&page=1" and not any("never-asked" in url for url in asked)
    assert entry["platform"] == "Shopify" and entry["source"] == store and entry["notes"] == []
    board, sticker = entry["products"]
    assert board == {
        "title": "Creator Board",
        "handle": "creator-board",
        "url": f"{store}/products/creator-board",
        "vendor": "Work Louder",
        "type": "Keyboards",
        "tags": ["new", "modular"],
        "price_min": 199.0,
        "price_max": 249.5,
        "variants": 3,
        "available": True,
        "images": ["https://cdn.shopify.com/board.jpg"],
        "thumbnail": "",
        "gallery": None,
        "pictures": [],
        "published_at": "2026-11-02T10:00:00-05:00",
        "updated_at": "2026-12-01T10:00:00-05:00",
    }
    assert sticker["price_min"] is None and sticker["available"] is None and sticker["tags"] == []
    assert entry["collections"] == [{"title": "Boards", "handle": "boards", "products": 4}, {"title": "Odd", "handle": "odd", "products": None}]
    assert entry["store"]["name"] == "Shop" and entry["store"]["ships_to_countries"] == 2 and entry["store"]["province"] == ""
    assert entry["summary"] == {
        "products": 2,
        "listed": 2,
        "variants": 3,
        "available": 1,
        "availability_known": 1,
        "price_min": 199.0,
        "price_max": 249.5,
        "newest": "2026-11-02T10:00:00-05:00",
        "vendors": [{"name": "Work Louder", "products": 1}],
        "types": [{"name": "Keyboards", "products": 1}],
    }


def test_shopify_catalog_is_read_page_by_page_and_stops_at_the_limit(monkeypatch):
    monkeypatch.setattr(commerce, "SHOPIFY_PAGE_SIZE", 2)
    monkeypatch.setattr(commerce, "SHOPIFY_MAX_PRODUCT_PAGES", 2)
    store = "https://shop.example"
    item = {"title": "A", "handle": "a", "variants": [{"price": "1"}]}
    fetch, asked = _shopify({f"{store}/products.json?limit=2&page={page}": {"products": [item, item]} for page in (1, 2, 3)})
    entry = commerce.read_shopify(["shop.example"], fetch)
    assert len(entry["products"]) == 4 and not any("page=3" in url for url in asked)
    assert entry["notes"][0].startswith("The catalog is longer than the 4 products read")
    # Collections and the store description were refused; the catalog is still reported.
    assert len(entry["notes"]) == 3 and entry["collections"] == [] and entry["store"] == {}


def test_a_store_that_serves_no_catalog_says_so():
    fetch, _ = _shopify({"https://a.example/products.json?limit=250&page=1": {"error": "no"}})
    entry = commerce.read_shopify(["a.example", "b.example"], fetch)
    assert entry["products"] == [] and entry["source"] == "" and entry["summary"] == {}
    assert entry["notes"] == ["The store's catalog could not be read: a.example (the answer had no list of products); b.example (HTTP 404)."]


def test_commerce_entry_depends_on_the_platform():
    assert commerce.collect(None, "shop.example", []) is None
    # A platform with no reader of its own is read from the store's product pages.
    asked = []

    def no_sitemap(url, limit):
        asked.append(url)
        raise commerce.Unreadable("HTTP 404")

    other = commerce.collect("WooCommerce", "shop.example", [], no_sitemap)
    assert asked == ["https://shop.example/robots.txt", "https://shop.example/sitemap.xml"]
    assert other["platform"] == "WooCommerce" and other["products"] == [] and "publishes no sitemap" in other["notes"][0]
    identifiers = [{"name": "Shopify store", "value": "s.myshopify.com"}, {"name": "Klaviyo", "value": "x"}, {"name": "Shopify store", "value": "s.myshopify.com"}]
    assert commerce.shopify_hosts("shop.example", identifiers) == ["s.myshopify.com", "shop.example"]


def test_report_has_a_commerce_section(site):
    profile = _profile(site, {"ShopKit": {"cats": [6], "meta": {"generator": "ShopKit"}}})
    assert report.best_in_category(profile, report.COMMERCE_CATEGORY) == "ShopKit" and report.best_in_category(profile, "CMS") is None
    assert "No commerce platform was detected." in report.to_markdown(profile)
    fetch, _ = _shopify(
        {
            "https://s.example/products.json?limit=250&page=1": {"products": [SHOPIFY_PRODUCT]},
            "https://s.example/meta.json": {"name": "Shop", "city": "Montréal", "country": "CA", "currency": "USD"},
        }
    )
    profile["commerce"] = commerce.read_shopify(["s.example"], fetch)
    text = report.to_markdown(profile)
    assert "Platform: Shopify, read from https://s.example" in text
    assert "- Store: Shop, Montréal, CA, prices in USD" in text
    assert "- 1 products with 3 variants, priced from 199.00 USD to 249.50 USD" in text
    assert "| Creator Board | Keyboards | 199.00 to 249.50 USD | 3 |" in text


def test_product_pictures_are_saved_as_small_copies_and_listed_for_the_library(site, tmp_path):
    products = [
        {"handle": "creator-board", "images": ["https://cdn.shopify.com/board.jpg?v=7&width=2000"], "thumbnail": ""},
        {"handle": "no-picture", "images": [], "thumbnail": ""},
        {"handle": "plain-http", "images": ["http://cdn.shopify.com/x.jpg"], "thumbnail": ""},
        {"handle": "refused", "images": ["https://cdn.shopify.com/refused.jpg"], "thumbnail": ""},
        {"handle": "a-page", "images": ["https://cdn.shopify.com/page.jpg"], "thumbnail": ""},
        {"handle": "odd", "images": ["https://cdn.shopify.com/odd.png"], "thumbnail": ""},
    ]
    entry = {"products": products, "notes": []}
    asked = []

    def fetch(url):
        asked.append(url)
        if "refused" in url:
            raise commerce.Unreadable("HTTP 403")
        return ("text/html", b"<html>") if "page" in url else ("image/png" if "odd" in url else "image/jpeg", b"picture")

    file = tmp_path / "shop.example" / "thumbnails.json"
    commerce.save_thumbnails(entry, file, fetch)
    assert "https://cdn.shopify.com/board.jpg?v=7&width=120" in asked and len(asked) == 4
    assert [product["thumbnail"] for product in products] == ["p0", "", "", "", "", "p3"]
    assert json.loads(file.read_text()) == {"p0": "data:image/jpeg;base64,cGljdHVyZQ==", "p3": "data:image/png;base64,cGljdHVyZQ=="}
    assert entry["notes"] == ["The pictures of 2 products could not be saved."]

    report.write(_profile(site, {}), tmp_path / "shop.example")
    index, files = report.write_library(tmp_path)
    assert json.loads(index.read_text())["sites"][0]["thumbnails"] == "profiles/shop.example.thumbnails.json"
    assert {"as": "profiles/shop.example.thumbnails.json", "path": str(file)} in files

    # A run that finds no commerce platform, or no picture, leaves no file behind.
    commerce.save_thumbnails(None, file, fetch)
    assert not file.exists()
    commerce.save_thumbnails({"products": products[1:3], "notes": []}, file, fetch)
    assert not file.exists() and json.loads(report.write_library(tmp_path)[0].read_text())["sites"][0]["thumbnails"] == ""


def test_gallery_pictures_are_saved_in_numbered_files_and_listed_for_the_library(site, tmp_path, monkeypatch):
    def product(handle, *images):
        return {"handle": handle, "images": list(images), "thumbnail": "", "gallery": None, "pictures": []}

    products = [
        product("board", "https://cdn.shopify.com/a.jpg?v=7&width=2000", "https://cdn.shopify.com/refused.jpg", "https://cdn.shopify.com/b.jpg"),
        product("no-picture"),
        product("many", *[f"https://cdn.shopify.com/m{number}.jpg" for number in range(commerce.GALLERY_PICTURES + 3)]),
        product("all-refused", "https://cdn.shopify.com/refused.jpg"),
    ]
    entry = {"products": products, "notes": []}
    asked = []

    def fetch(url):
        asked.append(url)
        if "refused" in url:
            raise commerce.Unreadable("HTTP 403")
        return "image/jpeg", b"picture"

    picture = "data:image/jpeg;base64,cGljdHVyZQ=="
    folder = tmp_path / "shop.example"
    folder.mkdir()
    (folder / "gallery-7.json").write_text("{}")  # left by an earlier run
    # Room for one product's pictures in a file, so the second product starts a second file.
    monkeypatch.setattr(commerce, "GALLERY_FILE_BYTES", len(picture) * 3)
    commerce.save_gallery(entry, folder, report.GALLERY_FILE, fetch)
    assert "https://cdn.shopify.com/a.jpg?v=7&width=800" in asked and len(asked) == 3 + commerce.GALLERY_PICTURES + 1
    assert [(p["gallery"], p["pictures"]) for p in products] == [
        (0, ["p0-0", "p0-2"]),
        (None, []),
        (1, [f"p2-{place}" for place in range(commerce.GALLERY_PICTURES)]),
        (None, []),
    ]
    assert sorted(file.name for file in folder.glob("gallery-*.json")) == ["gallery-0.json", "gallery-1.json"]
    assert json.loads((folder / "gallery-0.json").read_text()) == {"p0-0": picture, "p0-2": picture}
    assert entry["notes"] == ["2 gallery pictures could not be saved."]

    report.write(_profile(site, {}), folder)
    index, files = report.write_library(tmp_path)
    served = ["profiles/shop.example.gallery-0.json", "profiles/shop.example.gallery-1.json"]
    assert json.loads(index.read_text())["sites"][0]["galleries"] == served
    assert [file for file in files if "gallery" in file["as"]] == [{"as": served[number], "path": str(folder / f"gallery-{number}.json")} for number in (0, 1)]

    # A store past the limit keeps the pictures of its first products and says so.
    monkeypatch.setattr(commerce, "MAX_GALLERY_PICTURES", 4)
    late = {"products": [product("board", "https://cdn.shopify.com/a.jpg"), product("many", *[f"https://cdn.shopify.com/m{n}.jpg" for n in range(5)])], "notes": []}
    commerce.save_gallery(late, folder, report.GALLERY_FILE, fetch)
    assert [p["pictures"] for p in late["products"]] == [["p0-0"], []]
    assert late["notes"] == ["Gallery pictures were saved for the first 1 products only."]

    # A run that finds no commerce platform leaves no file behind.
    commerce.save_gallery(None, folder, report.GALLERY_FILE, fetch)
    assert not list(folder.glob("gallery-*.json"))


def test_a_store_without_a_catalog_reader_is_sampled_from_its_product_pages(monkeypatch):
    def page(name, price, stock, extra=""):
        data = {"@context": "https://schema.org", "@graph": [{"@type": "WebPage"}, {
            "@type": ["Product"], "name": name, "sku": name.upper(), "brand": {"@type": "Brand", "name": "Acme"},
            "image": ["https://img.example/a.jpg", {"@type": "ImageObject", "url": "https://img.example/b.jpg"}],
            "offers": {"@type": "Offer", "price": price, "priceCurrency": "EUR", "availability": f"https://schema.org/{stock}"},
        }]}
        return f"<html><script type='application/ld+json'>{json.dumps(data)}</script>{extra}</html>"

    products = [f"https://shop.example/p/printers/p{number}" for number in range(10)]
    pages = {
        "https://shop.example/robots.txt": "User-agent: *\nSitemap: https://shop.example/sitemap_index.xml\n",
        "https://shop.example/sitemap_index.xml": "<sitemapindex><sitemap><loc>https://shop.example/sitemap_pages.xml</loc></sitemap>"
        "<sitemap><loc> https://shop.example/sitemap_products.xml </loc></sitemap><sitemap><loc>http://shop.example/plain.xml</loc></sitemap></sitemapindex>",
        "https://shop.example/sitemap_pages.xml": "<urlset><url><loc>https://shop.example/about</loc></url><url><loc>https://elsewhere.example/x</loc></url></urlset>",
        "https://shop.example/sitemap_products.xml": "<urlset>" + "".join(f"<url><loc><![CDATA[{address}]]></loc></url>" for address in products) + "</urlset>",
        "https://shop.example/about": "<html><script type=\"application/ld+json\">{not json</script></html>",
    }
    pages |= {address: page(f"p{number}", 10 + number, "OutOfStock" if number == 9 else "InStock") for number, address in enumerate(products)}
    del pages[products[4]]  # one product page is refused
    asked = []

    def fetch(url, limit):
        asked.append(url)
        if url not in pages:
            raise commerce.Unreadable("HTTP 403")
        return pages[url]

    monkeypatch.setattr(commerce, "SAMPLED_PRODUCTS", 4)
    entry = commerce.read_product_pages("ShopKit", "shop.example", fetch)
    # The sitemap named for products is tried first, the plain-http one never; no page is read twice.
    assert asked.index(products[0]) < asked.index("https://shop.example/about")
    assert "http://shop.example/plain.xml" not in asked and len(asked) == len(set(asked)) and "https://elsewhere.example/x" not in asked
    # Four pages spread evenly through the ten listed: the first, the last and two between.
    assert [product["url"] for product in entry["products"]] == [products[0], products[3], products[6], products[9]]
    first, last = entry["products"][0], entry["products"][-1]
    assert first == {
        "title": "p0", "handle": "P0", "url": products[0], "vendor": "Acme", "type": "Printers", "tags": [],
        "price_min": 10.0, "price_max": 10.0, "variants": 1, "available": True,
        "images": ["https://img.example/a.jpg", "https://img.example/b.jpg"], "thumbnail": "", "gallery": None, "pictures": [],
        "published_at": "", "updated_at": "",
    }
    assert last["available"] is False and last["price_min"] == 19.0
    assert entry["source"] == "https://shop.example" and "sitemap" in entry["method"] and entry["store"]["currency"] == "EUR"
    assert entry["summary"]["products"] == 4 and entry["summary"]["listed"] == 10
    assert entry["notes"] == ["The store lists 10 product pages. 4 were read, spread evenly through the list, so the figures here describe a sample of the catalog."]
    text = "\n".join(report.commerce_markdown(entry))
    assert "- 4 of 10 listed products read with 4 variants" in text

    # A sitemap whose pages describe no product leaves a note and no catalog.
    none = commerce.read_product_pages("ShopKit", "shop.example", lambda url, limit: pages[url] if "product" not in url and "/p/" not in url and url in pages else (_ for _ in ()).throw(commerce.Unreadable("HTTP 404")))
    assert none["products"] == [] and "no page in the store's sitemap describes a product" in none["notes"][0]


def test_a_picture_wider_than_wanted_is_made_smaller_here():
    import base64
    import io

    from PIL import Image

    wide = io.BytesIO()
    Image.new("RGB", (1000, 500), "white").save(wide, "PNG")
    asked = []

    def fetch(url):
        asked.append(url)
        return "image/png", wide.getvalue()

    # Shopify's image host resizes on request; any other host is asked for the picture as it is.
    assert commerce._sized("https://img.example/a.png?io=fit", 120) == "https://img.example/a.png?io=fit"
    [picture] = commerce._data_urls(["https://img.example/a.png"], 120, fetch)
    kind, _, body = picture.partition(";base64,")
    assert kind == "data:image/webp" and Image.open(io.BytesIO(base64.b64decode(body))).size == (120, 60)
    # A picture already narrow enough is kept as it came.
    assert commerce._data_urls(["https://img.example/a.png"], 2000, fetch) == ["data:image/png;base64," + base64.b64encode(wide.getvalue()).decode()]


def test_contacts_are_what_the_pages_publish_about_the_business(site):
    from detector import contacts

    organization = {"@context": "https://schema.org", "@type": "Organization", "name": "Shop Ltd", "telephone": "+1 (514) 555-0100",
                    "address": {"@type": "PostalAddress", "streetAddress": "1 Rue Main", "addressLocality": "Montréal", "addressCountry": "CA"},
                    "contactPoint": [{"@type": "ContactPoint", "contactType": "customer service", "telephone": "+1-800-555-0199", "email": "Help@Shop.example"}],
                    "sameAs": ["https://www.instagram.com/shop/", "https://example.org/about"]}
    site.pages[0].html = f"""<a href="mailto:Hello@Shop.example?subject=Hi">Write</a> <a href='tel:+15145550100'>Call</a>
      <a href="https://www.facebook.com/sharer/sharer.php?u=x">Share</a> <a href="https://x.com/someone/status/123">A post</a> <a href="https://x.com/shop">X</a> <a href="https://twitter.com/shop">X again</a>
      <a href="https://www.linkedin.com/company/shop/">LinkedIn</a> <a href="https://www.youtube.com/watch?v=1">A video</a> <a href="tel:12">Ext</a>
      <img src="logo@2x.png"> <script type="application/ld+json">{json.dumps(organization)}</script>"""
    site.pages[0].text = "Press: press@shop.example. Not one: logo@2x.png, name@example.com, a@sentry.io"
    found = contacts.contacts(site)
    home = site.pages[0].url
    assert found["name"] == "Shop Ltd"
    assert found["emails"] == [{"address": address, "found_on": home} for address in ("hello@shop.example", "press@shop.example", "help@shop.example")]
    # One phone however it is written; the label comes from the contact point that names one.
    assert found["phones"] == [{"number": "+15145550100", "label": "", "found_on": home}, {"number": "+1-800-555-0199", "label": "customer service", "found_on": home}]
    assert found["addresses"] == [{"address": "1 Rue Main, Montréal, CA", "found_on": home}]
    # Accounts only: no share button, no post, no video, one address per network.
    assert found["social"] == [{"network": "Instagram", "url": "https://www.instagram.com/shop"}, {"network": "LinkedIn", "url": "https://www.linkedin.com/company/shop"}, {"network": "X", "url": "https://x.com/shop"}]
    profile = _profile(site, {})
    assert profile["contacts"] == found
    text = report.to_markdown(profile)
    assert "## Contact" in text and "- Phone: +1-800-555-0199 (customer service)" in text and "- Instagram: https://www.instagram.com/shop" in text
    site.pages[0].html = site.pages[0].text = ""
    assert "The pages read publish no contact details." in report.to_markdown(_profile(site, {}))

