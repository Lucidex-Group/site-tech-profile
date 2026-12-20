from detector import facts
from detector.evidence import Page, Site


def test_mail(site):
    mail = facts.mail(site)
    assert mail["mx"] == ["aspmx.l.google.com", "mx1.pphosted.com"]
    assert mail["spf_includes"] == ["_spf.google.com", "servers.mcsv.net"]
    assert mail["dmarc_policy"] == "quarantine"


def test_mail_without_records():
    mail = facts.mail(Site(domain="bare.example"))
    assert mail == {"mx": [], "spf": [], "spf_includes": [], "dmarc": [], "dmarc_policy": ""}


def test_verifications_name_known_services_and_keep_unknown_keys(site):
    found = facts.verifications(site, {"google-site-verification": "Google Search Console"})
    assert found == [
        {"key": "google-site-verification", "service": "Google Search Console", "recognised": True},
        {"key": "odd-thing-verification", "service": "", "recognised": False},
    ]


def test_identifiers_are_found_once_with_their_first_page(site):
    rules = [
        {"name": "Google Tag Manager container", "pattern": "\\b(GTM-[A-Z0-9]{4,10})\\b"},
        {"name": "Google Analytics 4 measurement ID", "pattern": "gtag\\(\\s*['\"]config['\"]\\s*,\\s*['\"](G-[A-Z0-9]{6,12})['\"]"},
        {"name": "Meta Pixel", "pattern": "facebook\\.com/tr/?\\?(?:[^#\\s\"']*&)?id=(\\d{10,20})\\b"},
    ]
    found = facts.identifiers(site, rules)
    assert [(i["name"], i["value"]) for i in found] == [
        ("Google Analytics 4 measurement ID", "G-ABC1234567"),
        ("Google Tag Manager container", "GTM-ABCD123"),
        ("Meta Pixel", "123456789012345"),
    ]
    assert {i["page"] for i in found} == {"https://shop.example/"}


def test_security_headers(site):
    report = {h["header"]: h for h in facts.security_headers(site)}
    assert report["strict-transport-security"]["present"] is True
    assert report["content-security-policy"]["present"] is False
    assert len(report) == 6


def test_report_only_csp_is_not_counted_as_set():
    page = Page(url="https://a.example/", headers={"content-security-policy-report-only": ["default-src 'self'"]})
    report = {h["header"]: h for h in facts.security_headers(Site(domain="a.example", pages=[page]))}
    assert report["content-security-policy"] == {
        "header": "content-security-policy",
        "purpose": "Limits what the page may load and run",
        "present": False,
        "value": "report-only: not enforced",
    }


def test_security_headers_when_every_page_was_blocked():
    blocked = Page(url="https://a.example/", blocked="the site answered with a Cloudflare challenge")
    assert facts.security_headers(Site(domain="a.example", pages=[blocked])) == []


def test_robots_groups_agents_that_share_a_rule(site):
    assert facts.robots(site) == {"present": True, "blocked_agents": ["GPTBot", "CCBot"], "sitemaps": ["https://shop.example/sitemap.xml"]}


def test_robots_absent():
    assert facts.robots(Site(domain="a.example")) == {"present": False, "blocked_agents": [], "sitemaps": []}


def test_robots_names_a_repeated_sitemap_once():
    site = Site(domain="a.example", robots="Sitemap: https://a.example/s.xml\nUser-agent: *\nAllow: /\nSitemap: https://a.example/s.xml\n")
    assert facts.robots(site)["sitemaps"] == ["https://a.example/s.xml"]


def test_contacted_hosts_leave_out_the_site_itself(site):
    site.pages[0].request_urls += ["https://shop.example/a.js", "https://cdn.shop.example/b.js", "https://www.facebook.com/x"]
    assert facts.contacted_hosts(site) == [
        {"host": "www.facebook.com", "requests": 2},
        {"host": "static.reviews.example", "requests": 1},
        {"host": "www.googletagmanager.com", "requests": 1},
    ]
