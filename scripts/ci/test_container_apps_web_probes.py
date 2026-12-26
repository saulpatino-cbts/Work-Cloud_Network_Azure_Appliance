"""Offline guard: a database outage must not restart the web tier.

AZURE #165, mirroring AWS #189 and core #338. The web image's `/api/health`
answers 503 while the database is unreachable. A Container Apps HTTP probe
passes only on 200-399 and Container Apps has no exec probe, so an HTTP
liveness or startup probe on `/api/health` turns a database outage into a
restart loop. The appliance therefore requires, on `azurerm_container_app`
"web":

* liveness: `transport = "TCP"` on the web port, with no `path`;
* startup: `transport = "TCP"` on the web port, with no `path`;
* readiness: `transport = "HTTP"` on `/api/health`, so a replica leaves the
  load balancer while the database is down and rejoins without a restart.

A value the guard cannot read as a literal is a finding. Nothing here proves
the deployed revision behaves this way; no cloud was touched.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tf_source import read, terraform_files  # noqa: E402
from test_frontdoor_viewer_header_strip import (  # noqa: E402
    attr,
    iter_blocks,
    iter_resources,
)

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"

#: Each probe's exact right-hand sides. Compared as raw source text, so a
#: conditional (`"TCP" == x ? "HTTP" : "TCP"`), a variable, a trailing
#: expression or a case change is a finding, not a pass. None means the
#: argument must be absent.
EXPECTED = {
    "liveness_probe": {"transport": '"TCP"', "port": "var.web_target_port", "path": None},
    "startup_probe": {"transport": '"TCP"', "port": "var.web_target_port", "path": None},
    "readiness_probe": {"transport": '"HTTP"', "port": "var.web_target_port", "path": '"/api/health"'},
}


def probe_findings(path, probe, blocks):
    """What is wrong with the web app's `probe` blocks."""
    if len(blocks) != 1:
        return [f"{path}: web declares {len(blocks)} {probe} blocks, expected exactly 1"]
    found = []
    for name, expected in EXPECTED[probe].items():
        actual = attr(blocks[0], name)
        if actual == expected:
            continue
        if expected is None:
            found.append(
                f"{path}: web {probe} sets {name} {actual}; it must be a TCP check that does not "
                "depend on /api/health, which returns 503 while the database is down"
            )
        else:
            found.append(f"{path}: web {probe} {name} is {actual!r}, expected exactly {expected}")
    return found


def findings(sources):
    found = []
    webs = 0
    for path, rtype, rname, body in iter_resources(sources):
        if (rtype, rname) != ("azurerm_container_app", "web"):
            continue
        webs += 1
        blocks = [(header, block) for header, block in iter_blocks(body) if header in EXPECTED]
        for probe in EXPECTED:
            found += probe_findings(path, probe, [block for header, block in blocks if header == probe])
    if webs != 1:
        found.append(f'found {webs} azurerm_container_app "web" resources, expected exactly 1')
    return found


WEB_OK = """
resource "azurerm_container_app" "web" {
  template {
    container {
      liveness_probe {
        transport = "TCP"
        port      = var.web_target_port
      }
      readiness_probe {
        transport = "HTTP"
        port      = var.web_target_port
        path      = "/api/health"
      }
      startup_probe {
        transport = "TCP"
        port      = var.web_target_port
      }
    }
  }
}
"""


class WebProbeTreeTests(unittest.TestCase):
    def test_the_tree_keeps_web_liveness_off_the_database(self):
        sources = {str(path.relative_to(ROOT)): read(path) for path in terraform_files(TERRAFORM_DIR)}
        self.assertEqual(findings(sources), [])


class WebProbeGuardTests(unittest.TestCase):
    def assert_caught(self, source, fragment):
        result = findings({"synthetic.tf": source})
        self.assertTrue(any(fragment in item for item in result), result)

    def test_fixture_passes(self):
        self.assertEqual(findings({"synthetic.tf": WEB_OK}), [])

    def test_http_liveness_on_health_is_a_finding(self):
        # The pre-#165 shape: fails on the 503 /api/health returns with the database down.
        bad = WEB_OK.replace(
            'liveness_probe {\n        transport = "TCP"\n        port      = var.web_target_port\n',
            'liveness_probe {\n        transport = "HTTP"\n        port      = var.web_target_port\n'
            '        path      = "/api/health"\n',
        )
        self.assert_caught(bad, "liveness_probe transport is '\"HTTP\"'")
        self.assert_caught(bad, "liveness_probe sets path")

    def test_http_startup_is_a_finding(self):
        bad = WEB_OK.replace(
            'startup_probe {\n        transport = "TCP"',
            'startup_probe {\n        transport = "HTTP"',
        )
        self.assert_caught(bad, "startup_probe transport is '\"HTTP\"'")

    def test_readiness_off_health_is_a_finding(self):
        bad = WEB_OK.replace('path      = "/api/health"', 'path      = "/"')
        self.assert_caught(bad, "readiness_probe path")

    def test_missing_or_non_literal_probe_is_a_finding(self):
        missing = WEB_OK.replace(
            'startup_probe {\n        transport = "TCP"\n        port      = var.web_target_port\n      }', ""
        )
        self.assert_caught(missing, "0 startup_probe blocks")
        non_literal = WEB_OK.replace('transport = "TCP"', "transport = var.t", 1)
        self.assert_caught(non_literal, "liveness_probe transport is 'var.t'")

    def test_wrong_port_is_a_finding(self):
        bad = WEB_OK.replace("port      = var.web_target_port", "port      = 8080", 1)
        self.assert_caught(bad, "liveness_probe port")

    def test_conditional_or_case_changed_value_is_a_finding(self):
        # PR #172 review: a quoted prefix or a lower-cased compare must not pass.
        for old, new, fragment in (
            ('transport = "TCP"', 'transport = "TCP" == "TCP" ? "HTTP" : "TCP"', "liveness_probe transport"),
            ('path      = "/api/health"', 'path      = "/API/HEALTH"', "readiness_probe path"),
            ('path      = "/api/health"', 'path      = "/api/health" == "" ? "/" : "/api/health"', "readiness_probe path"),
            ('transport = "HTTP"', 'transport = "http"', "readiness_probe transport"),
        ):
            with self.subTest(new=new):
                self.assert_caught(WEB_OK.replace(old, new, 1), fragment)

    def test_no_web_app_is_not_a_pass(self):
        self.assert_caught("", 'expected exactly 1')


if __name__ == "__main__":
    unittest.main()
