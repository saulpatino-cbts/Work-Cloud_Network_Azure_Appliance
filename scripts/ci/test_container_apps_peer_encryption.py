"""Offline guard: the cna-web -> cna-api hop inside the environment stays encrypted.

AZURE ARCH-03, issue #46. cna-web reaches cna-api at `http://<prefix>-ca-api`, and every
request carries CNA_API_TOKEN as a bearer token. The finding asked what actually travels on
that wire. Microsoft answers it plainly, and the answer was the bad one:

    "By default, traffic between container apps in the same environment uses HTTP."
    https://learn.microsoft.com/azure/spring-apps/migration/migrate-to-azure-container-apps-custom-domain#inter-application-traffic

    "By default, peer-to-peer encryption is disabled."
    https://learn.microsoft.com/azure/container-apps/ingress-environment-configuration#peer-to-peer-encryption-in-the-azure-container-apps-environment

So the hop was genuinely plaintext, and a bearer token rode it. The fix is the environment
setting, not the URL scheme, and this guard pins the setting.

WHY NOT JUST WRITE `https://`. Three documented reasons, and they are the reason this guard
polices `mutual_tls_enabled` rather than the string `https`:

  * A call to an app's FQDN "is first sent to the edge ingress proxy". The proxy terminates
    TLS. Without peer-to-peer encryption the proxy-to-app leg is still plaintext, so the
    scheme change moves the plaintext rather than removing it.
  * A call by app NAME is "sent directly to app B and ... TLS encrypted" once the setting is
    on. That is the call this repository makes, and it needs no scheme change at all.
  * Microsoft warns that internal HTTPS makes certificate verification the caller's problem,
    "because the domain name might not match the certificate's Common Name (CN) or Subject
    Alternative Name (SAN)". Nothing in this repository handles that, and nothing here can
    test it without a deploy.

`http://` in CNA_API_INTERNAL_URL is therefore CORRECT, but only while peer-to-peer
encryption is on. The two are one fact, so this guard reads them together: a plaintext
internal URL is a finding unless the encryption setting is pinned on everywhere. Deleting
the setting and leaving the URL alone is exactly the silent regression #46 describes, and it
turns this file red.

In azurerm the one argument `mutual_tls_enabled` sets both ARM properties the feature uses,
`peerAuthentication.mtls.enabled` and `peerTrafficConfiguration.encryption.enabled`
(hashicorp/terraform-provider-azurerm v4.81.0,
internal/services/containerapps/container_app_environment_resource.go). There is no separate
`peer_traffic_configuration` argument in the provider; a future rename is a Terraform edit
that fails here first.

WHAT THIS DOES NOT PROVE:

  * Nothing about a live environment. No plan, no apply, no Azure call. That the setting is
    declared is static evidence; that the wire is encrypted is not verified here.
  * Nothing about authorization. Microsoft is explicit that peer-to-peer encryption
    authenticates apps in the environment but "doesn't support authorization for access
    control between applications". CNA_API_TOKEN is still what authorizes the call, and
    anything else in the environment can still reach cna-api.
  * Nothing about the latency cost. Microsoft notes enabling it "may increase response
    latency and reduce maximum throughput in high-load scenarios"; that is a tradeoff the
    owner accepted, not something measured here.

Discovery goes through scripts/ci/tf_source.py, and the block helpers are imported from
test_container_apps_private_origin.py so there is one parser, not a second copy.

Standard library only: CI runs this with a bare `python3`.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_container_apps_private_origin import (  # noqa: E402
    resource_declarations,
    root_module_body,
    variable_block,
    workload_roots,
)
from tf_source import code_lines, read, terraform_files  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM = ROOT / "infra" / "terraform"
COMPUTE_VARIABLES = TERRAFORM / "modules" / "compute" / "variables.tf"
README = ROOT / "README.md"

#: The module variable that carries the setting, and the resource argument it feeds.
SETTING_VARIABLE = "container_apps_peer_to_peer_encryption_enabled"
RESOURCE_ARGUMENT = "mutual_tls_enabled"

#: `name = value` where the value may be an expression, not only a literal. The neighbouring
#: guard's `_ARGUMENT` accepts a quoted string or a bare boolean and nothing else, which is
#: right for the values it reads and wrong for `= var.something`.
def _argument(name):
    return re.compile(r"^\s*%s\s*=\s*(?P<value>.+?)\s*$" % re.escape(name))


def argument_expressions(lines, name):
    """Every assignment of `name` among `lines`, as written, expression included."""
    pattern = _argument(name)
    return [match.group("value") for match in map(pattern.match, lines) if match]


#: A CNA_API_INTERNAL_URL assignment, whatever the alignment padding.
_INTERNAL_URL = re.compile(r"^\s*CNA_API_INTERNAL_URL\s*=\s*(?P<value>.+?)\s*$")


def internal_url_values(lines):
    """Every CNA_API_INTERNAL_URL value among `lines`, as written.

    A pure function over already-read lines so the negative case below can prove the
    detection fires without touching the repository.
    """
    return [match.group("value") for match in map(_INTERNAL_URL.match, lines) if match]


def plaintext_internal_urls(lines):
    """The CNA_API_INTERNAL_URL values among `lines` whose scheme is plaintext `http://`."""
    return [value for value in internal_url_values(lines) if "http://" in value]


class PeerEncryptionTests(unittest.TestCase):
    maxDiff = None

    def test_the_scan_sees_the_terraform_tree(self):
        """Without this every assertion below could pass on an empty file list."""
        self.assertGreater(
            len(terraform_files()),
            20,
            "tf_source.terraform_files() found almost nothing; the assertions "
            "below would all pass vacuously",
        )
        self.assertNotEqual(
            resource_declarations("azurerm_container_app_environment"),
            [],
            "no azurerm_container_app_environment is declared anywhere in the "
            "tree, so this guard is asserting nothing",
        )
        self.assertNotEqual(workload_roots(), [], "no workload root was discovered")

    def test_every_container_apps_environment_enables_peer_encryption(self):
        """Discovered, not listed: an environment in a new module is covered too."""
        offenders = []
        for path, body in resource_declarations("azurerm_container_app_environment"):
            relative = path.relative_to(ROOT).as_posix()
            values = argument_expressions(body, RESOURCE_ARGUMENT)
            if not values:
                offenders.append(
                    "%s: azurerm_container_app_environment sets no %s, so peer-to-peer "
                    "encryption falls back to the Azure default, which is OFF. Traffic "
                    "between cna-web and cna-api is then plaintext HTTP on the "
                    "environment's subnet, carrying CNA_API_TOKEN." % (relative, RESOURCE_ARGUMENT)
                )
                continue
            for value in values:
                if value not in ("true", "var.%s" % SETTING_VARIABLE):
                    offenders.append(
                        "%s: %s = %s. It must be `true` or `var.%s`; anything else can "
                        "resolve false and silently return the hop to plaintext."
                        % (relative, RESOURCE_ARGUMENT, value, SETTING_VARIABLE)
                    )
        self.assertEqual(offenders, [], "\n".join(offenders))

    def test_the_module_default_is_on(self):
        """A root that omits the argument must still get an encrypted hop."""
        body = variable_block(COMPUTE_VARIABLES, SETTING_VARIABLE)
        self.assertEqual(
            argument_expressions(body, "default"),
            ["true"],
            "variable %r in modules/compute/variables.tf must default to true: a "
            "workload root that omits it would otherwise create an environment with "
            "peer-to-peer encryption off." % SETTING_VARIABLE,
        )
        self.assertEqual(
            argument_expressions(body, "nullable"),
            ["false"],
            "variable %r must be nullable = false: an explicit null would reach the "
            "resource as an unset argument and take the Azure default, which is off."
            % SETTING_VARIABLE,
        )

    def test_every_workload_root_states_the_setting(self):
        """Stated in the root as well as defaulted, the way the private-origin pair is."""
        offenders = []
        for root in workload_roots():
            relative = root.relative_to(ROOT).as_posix()
            values = argument_expressions(root_module_body(root, "compute"), SETTING_VARIABLE)
            if values != ["true"]:
                offenders.append(
                    "%s: module \"compute\" passes %s = %s; it must state `true`. The "
                    "module default alone leaves a reader of the root unable to see "
                    "whether the hop is encrypted." % (relative, SETTING_VARIABLE, values or "nothing")
                )
        self.assertEqual(offenders, [], "\n".join(offenders))

    def test_a_plaintext_internal_url_is_only_allowed_while_encryption_is_on(self):
        """The two facts are one fact, so they are read together.

        `http://<app-name>` is the correct spelling *because* the platform encrypts that
        call. Removing the encryption setting without touching the URL is the regression
        this guard exists for, and it is caught by the assertions above; this one refuses
        the other half — a plaintext URL declared somewhere no encryption setting governs.
        """
        governed = {root.relative_to(ROOT).as_posix() for root in workload_roots()}
        offenders = []
        for path in terraform_files():
            relative = path.relative_to(ROOT).as_posix()
            for value in plaintext_internal_urls(code_lines(path)):
                if path.parent.relative_to(ROOT).as_posix() in governed:
                    continue
                offenders.append(
                    "%s: CNA_API_INTERNAL_URL = %s is plaintext and is declared outside "
                    "a workload root, where no %s argument governs it. A plaintext "
                    "internal URL is only safe while the environment that carries it has "
                    "peer-to-peer encryption on." % (relative, value, SETTING_VARIABLE)
                )
        self.assertEqual(offenders, [], "\n".join(offenders))

    def test_the_internal_url_is_declared_at_all(self):
        """Fail closed: if nobody declares it, the assertion above proves nothing."""
        found = [
            value
            for path in terraform_files()
            for value in internal_url_values(code_lines(path))
        ]
        self.assertNotEqual(
            found,
            [],
            "CNA_API_INTERNAL_URL is declared nowhere in infra/terraform. Either the web "
            "tier lost its API address or this guard has stopped reading the right tree.",
        )

    def test_the_readme_states_what_protects_the_hop(self):
        """A reader must be told the hop is encrypted by the platform, not by the scheme."""
        text = read(README)
        for phrase in (
            "container_apps_peer_to_peer_encryption_enabled = true",
            "peer-to-peer",
        ):
            self.assertIn(
                phrase,
                text,
                "README.md no longer contains %r. An operator who reads "
                "`http://` in the Terraform and nothing else will conclude the hop is "
                "plaintext, which is how this finding was raised in the first place."
                % phrase,
            )


class DetectionTests(unittest.TestCase):
    """The negative case: prove the detection fires on input that should be refused.

    Synthetic lines, not the repository, so this stays true whatever the tree says.
    """

    maxDiff = None

    def test_a_plaintext_url_is_detected(self):
        lines = ['      CNA_API_INTERNAL_URL = "http://${local.name_prefix}-ca-api"']
        self.assertEqual(
            plaintext_internal_urls(lines), ['"http://${local.name_prefix}-ca-api"']
        )

    def test_an_https_url_is_not_flagged_as_plaintext(self):
        lines = ['  CNA_API_INTERNAL_URL = "https://${local.api_fqdn}"']
        self.assertEqual(internal_url_values(lines), ['"https://${local.api_fqdn}"'])
        self.assertEqual(plaintext_internal_urls(lines), [])

    def test_the_setting_reader_rejects_a_disabled_value(self):
        body = ["  mutual_tls_enabled = false"]
        self.assertEqual(argument_expressions(body, RESOURCE_ARGUMENT), ["false"])

    def test_the_setting_reader_accepts_the_variable_reference(self):
        body = ["  mutual_tls_enabled                 = var.%s" % SETTING_VARIABLE]
        self.assertEqual(
            argument_expressions(body, RESOURCE_ARGUMENT), ["var.%s" % SETTING_VARIABLE]
        )

    def test_a_commented_out_setting_is_not_read_as_present(self):
        """`code_lines` drops comments, so a `#` in front of the argument is not an escape."""
        self.assertEqual(
            argument_expressions(code_lines("  # mutual_tls_enabled = true"), RESOURCE_ARGUMENT),
            [],
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
