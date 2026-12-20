from detector.match import Engine, parse_pattern, resolve_version

from conftest import CATEGORIES


def detect(site, technologies):
    engine = Engine(technologies, CATEGORIES)
    return {d.name: d for d in engine.detect(site)}, engine


def test_pattern_tags_and_case():
    pattern = parse_pattern("Widget-([0-9.]+)\\.js\\;confidence:50\\;version:\\1")
    assert pattern.confidence == 50 and pattern.version == "\\1"
    assert pattern.search("https://x/WIDGET-2.5.1.js")


def test_uncompilable_pattern_is_reported_not_matched(site):
    found, engine = detect(site, {"Broken": {"cats": [1], "html": ["(unclosed"]}})
    assert found == {}
    assert engine.uncompilable == ["Broken: (unclosed"]


def test_javascript_named_group_is_accepted():
    assert parse_pattern("(?<major>\\d+)\\.x").search("4.x")


def test_version_templates():
    match = parse_pattern("kit(?: (\\d+))?(-pro)?").search("kit 4")
    assert resolve_version("\\1", match) == "4"
    assert resolve_version("\\2?pro:free", match) == "free"
    assert resolve_version("v\\1\\2", match) == "v4"


def test_each_kind_of_evidence(site):
    technologies = {
        "ByScriptSrc": {"cats": [59], "scriptSrc": ["widget-([0-9.]+)\\.min\\.js\\;version:\\1"]},
        "ByScripts": {"cats": [59], "scripts": ["window\\.Widget="]},
        "ByHeader": {"cats": [88], "headers": {"Server": "^cloudflare$"}},
        "ByHeaderPresence": {"cats": [88], "headers": {"X-Powered-By": ""}},
        "ByCookie": {"cats": [6], "cookies": {"_shop_session": ""}},
        "ByMeta": {"cats": [1], "meta": {"generator": "ShopKit ([\\d.]+)\\;version:\\1"}},
        "ByHtml": {"cats": [1], "html": ["<div id=\"app\""]},
        "ByText": {"cats": [1], "text": ["welcome to the shop"]},
        "ByCss": {"cats": [59], "css": ["\\.kit-button"]},
        "ByUrl": {"cats": [6], "url": ["/products/"]},
        "ByXhr": {"cats": [10], "xhr": ["tracker\\.example"]},
        "ByJs": {"cats": [59], "js": {"Widget.version": "^(.+)$\\;version:\\1"}},
        "ByDomList": {"cats": [1], "dom": ["#app"]},
        "ByDomAttribute": {"cats": [1], "dom": {"#app": {"attributes": {"data-kit": "^blue$"}}}},
        "ByDns": {"cats": [75], "dns": {"MX": ["aspmx\\.l\\.google\\.com"]}},
        "ByCertificate": {"cats": [88], "certIssuer": "Let's Encrypt"},
        "ByRobots": {"cats": [1], "robots": ["Disallow: /cart"]},
        "ByProbe": {"cats": [1], "probe": {"/kit_version": "kit ([\\d.]+)\\;version:\\1"}},
        "NotThere": {"cats": [1], "html": ["nothing like this"], "probe": {"/missing": ""}, "dom": ["#absent"], "js": {"Absent.thing": ""}},
    }
    found, _ = detect(site, technologies)
    assert set(found) == set(technologies) - {"NotThere"}
    assert found["ByScriptSrc"].version == "2.5.1"
    assert found["ByMeta"].version == "4.2"
    assert found["ByJs"].version == "2.5.1"
    assert found["ByProbe"].version == "4.2"
    assert found["ByUrl"].hits[0].page == "https://shop.example/products/keyboard"
    assert found["ByDns"].categories == ["Email"]


def test_confidence_adds_up_once_per_pattern_and_caps(site):
    technologies = {
        "Weak": {"cats": [1], "html": ["id=\"app\"\\;confidence:30"]},
        "Two": {"cats": [1], "html": ["id=\"app\"\\;confidence:30"], "text": ["welcome\\;confidence:40"]},
        "Capped": {"cats": [1], "html": ["id=\"app\"\\;confidence:80"], "text": ["welcome\\;confidence:80"]},
        # The same script address is on both pages; its pattern must count once.
        "Once": {"cats": [1], "scriptSrc": ["widget\\;confidence:40"]},
    }
    found, _ = detect(site, technologies)
    assert (found["Weak"].confidence, found["Two"].confidence, found["Capped"].confidence, found["Once"].confidence) == (30, 70, 100, 40)


def test_implies_carries_confidence_and_chains(site):
    technologies = {
        "Shop": {"cats": [6], "meta": {"generator": "ShopKit"}, "implies": ["Framework\\;confidence:50"]},
        "Framework": {"cats": [59], "implies": ["Language"]},
        "Language": {"cats": [27]},
        "Unrelated": {"cats": [1]},
    }
    found, _ = detect(site, technologies)
    assert set(found) == {"Shop", "Framework", "Language"}
    assert found["Framework"].confidence == 50 and found["Framework"].implied_by == ["Shop"]
    assert found["Language"].confidence == 50 and found["Language"].hits == []


def test_implied_name_missing_from_the_set_is_ignored(site):
    found, _ = detect(site, {"Shop": {"cats": [6], "meta": {"generator": "ShopKit"}, "implies": ["Nowhere"]}})
    assert set(found) == {"Shop"}


def test_excludes_removes_the_other(site):
    technologies = {
        "Real": {"cats": [1], "meta": {"generator": "ShopKit"}, "excludes": ["Lookalike"]},
        "Lookalike": {"cats": [1], "html": ["id=\"app\""]},
    }
    found, _ = detect(site, technologies)
    assert set(found) == {"Real"}


def test_requires_waits_for_the_required_technology(site):
    technologies = {
        "Plugin": {"cats": [59], "requires": ["Shop"], "html": ["id=\"app\""]},
        "Orphan": {"cats": [59], "requires": ["Absent"], "html": ["id=\"app\""]},
        "Theme": {"cats": [59], "requiresCategory": [6], "html": ["id=\"app\""]},
        "NoCategory": {"cats": [59], "requiresCategory": [88], "html": ["id=\"app\""]},
        "Shop": {"cats": [6], "meta": {"generator": "ShopKit"}},
        "Absent": {"cats": [1], "html": ["never"]},
    }
    found, _ = detect(site, technologies)
    assert set(found) == {"Shop", "Plugin", "Theme"}


def test_browser_queries_gather_what_dom_and_js_rules_need():
    engine = Engine(
        {
            "A": {"cats": [1], "dom": {"#app": {"attributes": {"data-kit": ""}, "text": "x"}}, "js": {"Widget.version": ""}},
            "B": {"cats": [1], "dom": ["#app", "footer"], "probe": {"/kit_version": ""}},
        },
        CATEGORIES,
    )
    queries = engine.browser_queries()
    assert queries["js"] == ["Widget.version"]
    assert queries["dom"] == [
        {"selector": "#app", "attributes": ["data-kit"], "properties": [], "text": True},
        {"selector": "footer", "attributes": [], "properties": [], "text": False},
    ]
    assert engine.probe_paths() == ["/kit_version"]
