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

THE POST-DEPLOY HALF (AZURE #114). The static assertions above are not enough on their own,
and the reason is in the provider. `mutual_tls_enabled` writes both ARM properties, but the
provider's Read function reads only `peerAuthentication.mtls.enabled` back into state;
`peerTrafficConfiguration.encryption.enabled` is never refreshed. Turn peer-to-peer
encryption off out of band — portal, `az containerapp env update`, a policy remediation, a
support action — and `terraform plan` reports NO drift while this file stays green. The one
control the appliance relies on for confidentiality on that hop is the one control Terraform
cannot see change.

So `210-deploy.yml` reads the property off the deployed environment after apply and records
the verdict in the deployment manifest, where the verify job's evaluator refuses "healthy"
unless it is `passed`. `PostDeployVerificationTests` below asserts that step still exists,
still runs `record_peer_encryption_evidence.py`, still sits between the manifest writer and
the upload, and is not switched off; `VerdictTests` asserts the verdict does not fail open —
an unread property is `unreadable`, never `passed`.

WHAT THIS DOES NOT PROVE:

  * Nothing about a live environment. No plan, no apply, no Azure call. That the setting is
    declared is static evidence; that the wire is encrypted is not verified here. The
    post-deploy assertions prove the live check is WIRED, never that it ran or what it saw.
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

from record_peer_encryption_evidence import (  # noqa: E402
    DEFAULT_CHECK_NAME,
    FAILED,
    PASSED,
    UNREADABLE,
    classify,
)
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
COMPUTE_PROVIDERS = TERRAFORM / "modules" / "compute" / "providers.tf"
README = ROOT / "README.md"

#: The post-deploy half, added for AZURE #114. The static assertions above prove what the
#: repository says; these prove the one place that looks at the deployed environment still
#: exists and still reaches the verdict.
DEPLOY_WORKFLOW = ROOT / ".github" / "workflows" / "210-deploy.yml"
RECORDER = Path(__file__).resolve().parent / "record_peer_encryption_evidence.py"
EVALUATOR = Path(__file__).resolve().parent / "evaluate_deployment_evidence.py"
EVIDENCE_WRITER = Path(__file__).resolve().parent / "update_apply_evidence.py"

#: The live read itself. azurerm never refreshes this property, so this string is the only
#: thing in the repository that ever observes it.
LIVE_QUERY = "properties.peerTrafficConfiguration.encryption.enabled"
VERIFY_STEP_NAME = "Verify peer-to-peer encryption on the live environment"

#: A step header at the job's step indentation, used to cut one step out of the workflow
#: text. PyYAML is not available at this point in 300-validate — this guard runs before the
#: step that installs it — so the workflow is sliced, not parsed.
_STEP_HEADER = re.compile(r"^      - (?:name|uses|id|run|if):", re.MULTILINE)


def step_block(text, name):
    """The lines of the step called `name`, header included, or [] if there is none."""
    start = text.find("      - name: %s\n" % name)
    if start == -1:
        return []
    following = _STEP_HEADER.search(text, start + 1)
    end = following.start() if following else len(text)
    return text[start:end].splitlines()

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


class PostDeployVerificationTests(unittest.TestCase):
    """AZURE #114: the live check exists, is reachable, and reaches the verdict.

    The static assertions above would stay green through the exact scenario #114 is
    about — peer-to-peer encryption switched off out of band, azurerm never reading
    `peerTrafficConfiguration.encryption.enabled` back, `terraform plan` reporting no
    drift. The answer is a post-deploy read in `210-deploy.yml`. These cases exist so
    that answer cannot be deleted, skipped or quietly neutered later: a check nobody runs
    is worth exactly as much as the drift detection it replaced.
    """

    maxDiff = None

    def setUp(self):
        self.workflow = DEPLOY_WORKFLOW.read_text(encoding="utf-8")
        self.step = step_block(self.workflow, VERIFY_STEP_NAME)

    def test_the_recorder_script_exists(self):
        self.assertTrue(
            RECORDER.is_file(),
            "%s is gone; nothing turns the live read into a manifest verdict."
            % RECORDER.name,
        )

    def test_the_deploy_workflow_reads_the_live_property(self):
        self.assertIn(
            LIVE_QUERY,
            self.workflow,
            "210-deploy.yml no longer queries %r. That query is the ONLY thing in this "
            "repository that ever observes peer-to-peer encryption on a deployed "
            "environment: azurerm writes the property and never reads it back, so "
            "without this read a `terraform plan` that shows no drift is the only "
            "evidence anybody has, and it proves nothing (AZURE #114)." % LIVE_QUERY,
        )
        self.assertIn(
            "az containerapp env show",
            self.workflow,
            "the live read no longer calls `az containerapp env show`; the query string "
            "alone does not read anything.",
        )

    def test_the_verification_step_exists_and_runs_the_recorder(self):
        self.assertNotEqual(
            self.step,
            [],
            "210-deploy.yml has no step named %r. The post-deploy half of AZURE #114 "
            "has been removed." % VERIFY_STEP_NAME,
        )
        body = "\n".join(self.step)
        self.assertIn(
            RECORDER.name,
            body,
            "the %r step no longer runs %s, so whatever it reads never reaches the "
            "manifest and no evaluator can act on it."
            % (VERIFY_STEP_NAME, RECORDER.name),
        )
        self.assertIn(
            LIVE_QUERY,
            body,
            "the %r step no longer carries the live query itself." % VERIFY_STEP_NAME,
        )

    def test_the_verification_step_is_not_neutralized(self):
        """The ways to leave the step in place while killing it."""
        offenders = []
        for line in self.step:
            stripped = line.strip()
            if stripped.startswith("continue-on-error:"):
                offenders.append(
                    "the step carries %r: a failure in the live read would no longer be "
                    "visible as one." % stripped
                )
            if stripped.startswith("if:"):
                offenders.append(
                    "the step carries %r: a condition can skip the only live check this "
                    "repository has, and a skipped check reports nothing while the run "
                    "stays green." % stripped
                )
            for swallow in ("|| true", "|| :", "|| exit 0"):
                if swallow in line and RECORDER.name in line:
                    offenders.append(
                        "the recorder invocation swallows its exit status (%r)." % swallow
                    )
        self.assertEqual(offenders, [], "\n".join(offenders))

    def test_the_step_runs_where_the_manifest_already_exists(self):
        """It writes into the manifest, so it must sit between the writer and the upload."""
        writer = self.workflow.find(EVIDENCE_WRITER.name)
        verify = self.workflow.find("      - name: %s\n" % VERIFY_STEP_NAME)
        upload = self.workflow.find("staged-deployment-manifest-")
        self.assertNotEqual(writer, -1, "%s is no longer invoked" % EVIDENCE_WRITER.name)
        self.assertNotEqual(verify, -1, "the verification step is gone")
        self.assertNotEqual(upload, -1, "the staged manifest is no longer uploaded")
        self.assertLess(
            writer,
            verify,
            "the verification step now runs before %s creates the manifest it writes "
            "into; it would fail on a missing file instead of recording a verdict."
            % EVIDENCE_WRITER.name,
        )
        self.assertLess(
            verify,
            upload,
            "the verification step now runs after the manifest is uploaded, so its "
            "verdict never reaches the verify job that is supposed to act on it.",
        )

    def test_the_evaluator_still_refuses_a_check_that_is_not_passed(self):
        """The wiring to the verdict: the verify job is what withholds 'healthy'.

        The step deliberately never fails the apply — the evidence is the verdict, the
        same way the AI Foundry path check in the same job works. That only means
        anything while the evaluator keeps refusing a non-passed check.
        """
        evaluator = EVALUATOR.read_text(encoding="utf-8")
        self.assertIn(
            'state not in ("passed", "not_applicable")',
            evaluator,
            "evaluate_deployment_evidence.py no longer refuses a validation check that "
            "is not passed. The peer-to-peer encryption verdict is recorded there and "
            "nowhere else, so without this the live read has no consequence at all.",
        )
        self.assertIn(
            'data["health_status"] = "unverified"',
            evaluator,
            "the evaluator no longer marks a deployment with an outstanding check as "
            "unverified.",
        )

    def test_the_readme_states_that_a_clean_plan_proves_nothing(self):
        text = read(README)
        for phrase in (
            "Terraform writes this property but never reads it back",
            "A clean `terraform plan` does not prove the hop is\n  encrypted",
            "Encryption is not authorization",
            "public preview",
            "`unreadable` is\n  not a pass",
        ):
            self.assertIn(
                phrase,
                text,
                "README.md no longer contains %r. An engineer who sees a clean plan and "
                "is not told this will conclude the hop is encrypted when nothing has "
                "checked it (AZURE #114)." % phrase,
            )

    def test_the_provider_bump_note_is_where_a_bump_is_made(self):
        providers = read(COMPUTE_PROVIDERS)
        self.assertIn(
            "AZURE #114",
            providers,
            "modules/compute/providers.tf no longer names AZURE #114. The note belongs "
            "where an azurerm bump is made: if a later provider reads the property back "
            "or exposes peer_traffic_configuration, this workaround can be removed, and "
            "nobody will know to remove it if the note is not there.",
        )
        self.assertIn(
            "peerTrafficConfiguration",
            read(COMPUTE_VARIABLES),
            "modules/compute/variables.tf no longer records which ARM properties the "
            "argument writes, which is the fact #114 turns on.",
        )


class VerdictTests(unittest.TestCase):
    """The negative cases for the live read: it must not fail open.

    Pure calls into `classify`, so the three-way distinction is proven with no Azure
    session, no deploy and no network — which is the only way it can be proven here.
    """

    maxDiff = None

    def test_true_passes(self):
        state, message = classify("true", "0")
        self.assertEqual(state, PASSED)
        self.assertIn("encrypted", message)

    def test_a_trailing_newline_still_passes(self):
        self.assertEqual(classify("true\n", "0")[0], PASSED)

    def test_false_is_a_failure_and_says_it_was_read(self):
        state, message = classify("false", "0")
        self.assertEqual(state, FAILED)
        self.assertIn("read and it is off", message)
        self.assertIn("plaintext", message)

    def test_an_empty_answer_is_unreadable_not_passed(self):
        """The failure mode AZURE #114 names: an az CLI that does not surface the field."""
        state, message = classify("", "0")
        self.assertEqual(state, UNREADABLE)
        self.assertNotEqual(state, PASSED)
        self.assertIn("returned nothing", message)
        self.assertIn("not the same as reading false", message)

    def test_a_json_null_is_unreadable(self):
        self.assertEqual(classify("null", "0")[0], UNREADABLE)
        self.assertEqual(classify("None", "0")[0], UNREADABLE)

    def test_a_failed_az_call_is_unreadable_and_says_so(self):
        state, message = classify("", "2")
        self.assertEqual(state, UNREADABLE)
        self.assertIn("az read itself failed", message)

    def test_a_failed_az_call_is_not_rescued_by_stale_output(self):
        """Exit code first: output printed before a failure is not evidence."""
        self.assertEqual(classify("true", "1")[0], UNREADABLE)

    def test_an_unexpected_value_is_unreadable(self):
        state, message = classify("Enabled", "0")
        self.assertEqual(state, UNREADABLE)
        self.assertIn("neither true nor false", message)

    def test_the_three_verdicts_are_distinct(self):
        self.assertEqual(len({PASSED, FAILED, UNREADABLE}), 3)
        self.assertNotIn(
            UNREADABLE,
            ("passed", "not_applicable"),
            "the unreadable verdict must be a state the evaluator refuses; naming it "
            "something the evaluator accepts would make the check fail open.",
        )
        self.assertNotIn(FAILED, ("passed", "not_applicable"))


class RecorderIntegrationTests(unittest.TestCase):
    """The recorder writes the verdict where the evaluator will look for it."""

    maxDiff = None

    def _run(self, raw, exit_code):
        import json
        import os
        import subprocess
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "deployment-manifest.json"
            manifest.write_text(
                json.dumps({"validation_checks": {"terraform_apply": "passed"}}),
                encoding="utf-8",
            )
            env = dict(os.environ)
            env.update(
                {
                    "MANIFEST_PATH": str(manifest),
                    "PEER_ENCRYPTION_RAW": raw,
                    "PEER_ENCRYPTION_QUERY_EXIT": exit_code,
                    "PEER_ENCRYPTION_TARGET": "cae-test in rg-test",
                }
            )
            result = subprocess.run(
                [sys.executable, str(RECORDER)],
                env=env,
                capture_output=True,
                text=True,
            )
            return result, json.loads(manifest.read_text(encoding="utf-8"))

    def test_a_pass_is_recorded_and_the_other_checks_survive(self):
        result, data = self._run("true", "0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(data["validation_checks"][DEFAULT_CHECK_NAME], "passed")
        self.assertEqual(data["validation_checks"]["terraform_apply"], "passed")

    def test_an_unreadable_result_is_recorded_and_annotated(self):
        result, data = self._run("", "0")
        self.assertEqual(
            result.returncode,
            0,
            "the recorder must not fail the apply; the evidence is the verdict",
        )
        self.assertEqual(data["validation_checks"][DEFAULT_CHECK_NAME], "unreadable")
        self.assertIn("::error::", result.stdout)

    def test_a_false_reading_is_recorded_as_failed(self):
        result, data = self._run("false", "0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(data["validation_checks"][DEFAULT_CHECK_NAME], "failed")
        self.assertIn("::error::", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
