import pytest

from detector.evidence import Page, Site

CATEGORIES = {1: "CMS", 6: "Ecommerce", 10: "Analytics", 27: "Programming languages", 59: "JavaScript libraries", 75: "Email", 88: "Hosting"}


@pytest.fixture
def site() -> Site:
    """A small shop: two pages, DNS, a certificate and a robots.txt."""
    home = Page(
        url="https://shop.example/",
        status=200,
        headers={"server": ["cloudflare"], "x-powered-by": ["Express"], "strict-transport-security": ["max-age=63072000"]},
        cookies={"_shop_session": "abc123"},
        html='<html><head><meta name="generator" content="ShopKit 4.2"></head><body><div id="app" data-kit="blue"></div>'
        "<script>gtag('config', 'G-ABC1234567');</script></body></html>",
        text="Welcome to the shop",
        meta={"generator": ["ShopKit 4.2"]},
        script_src=["https://cdn.example/libs/widget-2.5.1.min.js", "https://www.googletagmanager.com/gtm.js?id=GTM-ABCD123"],
        scripts={"inline #1": "gtag('config', 'G-ABC1234567');", "https://cdn.example/libs/widget-2.5.1.min.js": "window.Widget={version:'2.5.1'}"},
        css=".kit-button{color:red}",
        xhr_hosts=["api.tracker.example"],
        request_urls=["https://www.googletagmanager.com/gtm.js?id=GTM-ABCD123", "https://www.facebook.com/tr/?id=123456789012345&ev=PageView"],
        dom={"#app": {"count": 1, "text": [], "attributes": {"data-kit": ["blue"]}, "properties": {}}},
        js={"Widget.version": "2.5.1", "ShopKit": "true"},
    )
    product = Page(
        url="https://shop.example/products/keyboard",
        status=200,
        html="<html><body>keyboard</body></html>",
        text="keyboard",
        script_src=["https://cdn.example/libs/widget-2.5.1.min.js", "https://static.reviews.example/loader.js"],
        request_urls=["https://static.reviews.example/loader.js"],
    )
    return Site(
        domain="shop.example",
        pages=[home, product],
        dns={
            "MX": ["aspmx.l.google.com", "mx1.pphosted.com"],
            "NS": ["ada.ns.cloudflare.com"],
            "TXT": [
                "v=spf1 include:_spf.google.com include:servers.mcsv.net ~all",
                "google-site-verification=abcdef",
                "odd-thing-verification=xyz",
            ],
        },
        dmarc=["v=DMARC1; p=quarantine; rua=mailto:d@shop.example"],
        cert_issuer="Let's Encrypt R11",
        robots="User-agent: GPTBot\nUser-agent: CCBot\nDisallow: /\n\nUser-agent: *\nDisallow: /cart\nSitemap: https://shop.example/sitemap.xml\n",
        probes={"/kit_version": "kit 4.2", "/missing": None},
    )
