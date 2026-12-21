"""Offline guard: Front Door must pass the 30-day portal link through uncached.

AZURE #125, core #260 (merged as core PR #263). The delivery portal link is
now `GET /api/portal/<token>` (and `/api/portal/<token>/d/<name>`) on the web
tier: it validates an HMAC-signed token and answers 302 to a storage URL with
a 300-second SAS. The web tier sends `Cache-Control: private, no-store` and
`Referrer-Policy: no-referrer` on every answer (core
apps/cna-web/lib/portal-route.ts). The core asked this appliance to verify,
not build, two things, and this guard is that verification kept standing:

1. The route reaches the web origin. Every `azurerm_cdn_frontdoor_route`
   matches exactly `["/*"]`, so no narrower route can capture `/api/portal/*`
   and send it elsewhere or apply different settings to it.
2. Nothing at the edge caches it. A cached 302 hands one client another
   client's short-lived storage credential and outlives revocation (the core
   checks revocation on every exchange; a cache would skip the exchange). So:
   no route declares a `cache` block, static or `dynamic` (azurerm 4.81:
   "To disable caching, do not provide the `cache` block"), every rule's
   `route_configuration_override_action` sets `cache_behavior = "Disabled"`
   explicitly and overrides no origin group, no rule rewrites or redirects
   the URL, and no response header action rewrites `Cache-Control` or
   `Referrer-Policy`. A value the guard cannot read as a literal is a
   finding, not a pass.

What this does NOT establish: that the deployed endpoint actually returns the
302 uncached, or that a real SAS comes back and downloads. Nothing here has
been deployed. The first-deploy check is on issue #125.

No Terraform, no cloud, Python standard library only: it reads the tree as
text, with the lexer the viewer-header guard already uses.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tf_source import read, terraform_files  # noqa: E402
from test_frontdoor_viewer_header_strip import (  # noqa: E402
    attr,
    iter_blocks,
    iter_resources,
    string_attr,
)

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"

#: The only route pattern under which `/api/portal/*` provably reaches the web
#: origin with the web route's settings.
EXPECTED_ROUTE_PATTERNS = '["/*"]'

#: Response headers the portal route depends on; the edge must not touch them.
PROTECTED_HEADERS = ("cache-control", "referrer-policy")


def block_name(header):
    """`cache` for both `cache` and `dynamic "cache"`: a dynamic block is the same block."""
    match = re.fullmatch(r'dynamic\s+"([^"]+)"', header)
    return match.group(1) if match else header


def findings(sources):
    """Everything that would let the edge reroute or cache the portal link.

    Fail closed: a value the guard cannot read as a literal (a variable, a
    local, a `dynamic` block's iterator) is a finding, because it can hold the
    unsafe value at plan time.
    """
    found = []
    routes = 0
    for path, rtype, rname, body in iter_resources(sources):
        if rtype == "azurerm_cdn_frontdoor_route":
            routes += 1
            patterns = attr(body, "patterns_to_match")
            if patterns is None or "".join(patterns.split()) != EXPECTED_ROUTE_PATTERNS:
                found.append(
                    f"{path}: route {rname} matches {patterns}, not {EXPECTED_ROUTE_PATTERNS}; "
                    "a narrower route can capture /api/portal/* away from the web origin"
                )
            if any(block_name(header) == "cache" for header, _ in iter_blocks(body)):
                found.append(
                    f"{path}: route {rname} declares a cache block; a cached /api/portal 302 "
                    "leaks one client's storage credential to another"
                )
        if rtype == "azurerm_cdn_frontdoor_rule":
            for header, inner in iter_blocks(body):
                name = block_name(header)
                if name == "route_configuration_override_action":
                    if string_attr(inner, "cache_behavior") != "disabled":
                        found.append(
                            f"{path}: rule {rname} overrides the route without an explicit "
                            f'cache_behavior = "Disabled" (got {attr(inner, "cache_behavior")}); '
                            "caching must stay off for /api/portal/*"
                        )
                    if attr(inner, "cdn_frontdoor_origin_group_id") is not None:
                        found.append(
                            f"{path}: rule {rname} overrides the origin group; /api/portal/* "
                            "must reach the web origin"
                        )
                if name in ("url_rewrite_action", "url_redirect_action"):
                    found.append(
                        f"{path}: rule {rname} declares a {name}; it can move or redirect "
                        "/api/portal/* before it reaches the web origin"
                    )
                if name == "response_header_action":
                    header_name = string_attr(inner, "header_name")
                    if header_name is None:
                        found.append(
                            f"{path}: rule {rname} has a response_header_action whose header_name "
                            "is not a literal; it could rewrite Cache-Control or Referrer-Policy"
                        )
                    elif header_name in PROTECTED_HEADERS:
                        found.append(
                            f"{path}: rule {rname} rewrites {header_name}; the portal route's "
                            "no-store / no-referrer answer must reach the browser unchanged"
                        )
    if routes == 0:
        found.append("no azurerm_cdn_frontdoor_route found; the guard is reading nothing")
    return found

ROUTE_OK = """
resource "azurerm_cdn_frontdoor_route" "web" {
  patterns_to_match = ["/*"]
}
"""


class PortalRouteTreeTests(unittest.TestCase):
    def test_the_tree_routes_and_never_caches_the_portal_link(self):
        sources = {str(path.relative_to(ROOT)): read(path) for path in terraform_files(TERRAFORM_DIR)}
        self.assertEqual(findings(sources), [])


class PortalRouteGuardTests(unittest.TestCase):
    """Each defect the guard exists for, planted in a synthetic tree."""

    def assert_caught(self, extra, fragment, base=ROUTE_OK):
        result = findings({"synthetic.tf": base + extra})
        self.assertTrue(any(fragment in item for item in result), result)

    def test_route_cache_block(self):
        cached = ROUTE_OK.replace(
            'patterns_to_match = ["/*"]',
            'patterns_to_match = ["/*"]\n  cache {\n    query_string_caching_behavior = "IgnoreQueryString"\n  }',
        )
        self.assert_caught("", "declares a cache block", base=cached)

    def test_narrower_route(self):
        extra = 'resource "azurerm_cdn_frontdoor_route" "api" {\n  patterns_to_match = ["/api/*"]\n}\n'
        self.assert_caught(extra, "can capture /api/portal")

    def test_rule_enables_caching(self):
        extra = (
            'resource "azurerm_cdn_frontdoor_rule" "c" {\n  actions {\n'
            '    route_configuration_override_action {\n      cache_behavior = "OverrideAlways"\n'
            "    }\n  }\n}\n"
        )
        self.assert_caught(extra, "without an explicit cache_behavior")

    def test_rule_rewrites_cache_control(self):
        extra = (
            'resource "azurerm_cdn_frontdoor_rule" "h" {\n  actions {\n'
            '    response_header_action {\n      header_action = "Overwrite"\n'
            '      header_name   = "Cache-Control"\n      value = "public, max-age=600"\n'
            "    }\n  }\n}\n"
        )
        self.assert_caught(extra, "rewrites cache-control")

    def test_disabled_caching_override_is_allowed(self):
        extra = (
            'resource "azurerm_cdn_frontdoor_rule" "c" {\n  actions {\n'
            '    route_configuration_override_action {\n      cache_behavior = "Disabled"\n'
            "    }\n  }\n}\n"
        )
        self.assertEqual(findings({"synthetic.tf": ROUTE_OK + extra}), [])

    def test_empty_tree_is_not_a_pass(self):
        self.assertTrue(findings({"synthetic.tf": ""}))

    def rule(self, actions):
        return 'resource "azurerm_cdn_frontdoor_rule" "r" {\n  actions {\n' + actions + "\n  }\n}\n"

    def test_dynamic_cache_block(self):
        cached = ROUTE_OK.replace(
            'patterns_to_match = ["/*"]',
            'patterns_to_match = ["/*"]\n  dynamic "cache" {\n    for_each = var.c\n    content {}\n  }',
        )
        self.assert_caught("", "declares a cache block", base=cached)

    def test_non_literal_or_missing_cache_behavior(self):
        for inner in ("cache_behavior = var.behavior", "compression_enabled = false"):
            with self.subTest(inner=inner):
                self.assert_caught(
                    self.rule("    route_configuration_override_action {\n      " + inner + "\n    }"),
                    'without an explicit cache_behavior = "Disabled"',
                )

    def test_origin_group_override(self):
        self.assert_caught(
            self.rule(
                "    route_configuration_override_action {\n"
                '      cache_behavior = "Disabled"\n'
                "      cdn_frontdoor_origin_group_id = azurerm_cdn_frontdoor_origin_group.other.id\n    }"
            ),
            "overrides the origin group",
        )

    def test_url_rewrite_and_redirect(self):
        for action in ("url_rewrite_action", "url_redirect_action"):
            with self.subTest(action=action):
                self.assert_caught(self.rule("    " + action + " {\n    }"), "declares a " + action)

    def test_non_literal_response_header_name(self):
        self.assert_caught(
            self.rule(
                '    response_header_action {\n      header_action = "Overwrite"\n'
                "      header_name   = local.header\n    }"
            ),
            "is not a literal",
        )

    def test_layout_and_request_side_headers_are_not_findings(self):
        spaced = ROUTE_OK.replace('["/*"]', '[ "/*" ]')
        request_side = self.rule(
            '    request_header_action {\n      header_action = "Delete"\n'
            '      header_name   = "Cache-Control"\n    }'
        )
        self.assertEqual(findings({"synthetic.tf": spaced + request_side}), [])


if __name__ == "__main__":
    unittest.main()
