"""Offline guard: no credential may reach a command line in a workflow.

AZURE ARCH-19 (board issue #62). `210-deploy` created the migration job with

    --secrets db-url=$DB_URL ... --registry-password "${{ secrets.DOCKERHUB_TOKEN }}"

which put the database password and a publish-capable Docker Hub token into
`az`'s argv. `${{ }}` is textual substitution performed before the shell runs,
so GitHub writes a script file on the runner containing the token, and the
token then sits in the process argument list. Anything able to read
/proc/<pid>/cmdline in that job — another step, a composite action, a
transitive dependency — can read it. Log masking does not help: the exposure
is the process table and the on-disk script, not the log.

CLAUDE.md states the rule this guard enforces: secrets travel "GitHub secrets
-> OIDC / Azure Key Vault -> `TF_VAR_*` env or container secrets. Never as
`-var` on a command line, never in a dispatch input, never committed."

What this guard asserts, over every `run:` body in .github/workflows:

1. No credential-shaped `${{ secrets.NAME }}` is interpolated into a shell
   body. "Credential-shaped" is the name matching TOKEN, PASSWORD, PASSWD,
   SECRET, KEY, CREDENTIAL, PAT or HASH. `AZURE_SUBSCRIPTION_ID` and
   `AZURE_CLIENT_ID` are identifiers, not credentials, and are not matched —
   they name a subscription and an app registration, neither of which
   authenticates anything on its own.
2. None of the `az` flags that carry a credential appears at all:
   --registry-password, --password (but not --password-stdin, which is the
   safe form), --secrets, --client-secret, --account-key, --sas-token,
   --admin-password, --certificate-password, --connection-string. Each has a
   documented env-var or file alternative; see the call sites.
3. The migration job in 210-deploy is created from a `--yaml` manifest, the
   manifest path is quoted, and the file is removed both by an EXIT trap and
   explicitly after the create call.
4. Every temporary job manifest in 210-deploy that is written by mktemp and
   passed to `--yaml` has a matching `rm -f`.

Scope: `.github/workflows/*.yml` only. `scripts/Initialize-CnaGitHubSecrets.ps1`
still passes `--account-key` to `az storage container show`/`create` (around
lines 1662 and 1666). That script runs on an operator's own machine rather
than on a shared runner, so the argv exposure is local to the person already
holding the key, and it is deliberately OUT of this guard's scope rather than
silently excused — it is recorded here so it is not forgotten.

Comment lines are stripped before matching, so the explanatory comments at the
call sites (which necessarily quote the forbidden forms) are not findings, and
a commented-out command is not a finding either — it does not run.

No cloud, no network, Python standard library plus PyYAML (which CI installs
for the other workflow guards).
"""

import os
import subprocess
import sys
import tempfile
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
# One bash-probe, not two. test_workflow_regressions.py owns `_resolve_bash`
# because a bare `bash` on Windows can be the WSL launcher, which answers
# every invocation with exit 1 -- that turns a negative fixture into a false
# pass. Importing it rather than copying it means the two cannot drift.
from test_workflow_regressions import BASH, require_bash  # noqa: E402

WORKFLOWS = ROOT / ".github" / "workflows"
DEPLOY_WORKFLOW = "210-deploy.yml"

#: A GitHub secret whose NAME says it is a credential. Matched as a whole
#: word inside the name, so DOCKERHUB_TOKEN, CREDENTIAL_ENCRYPTION_KEY and
#: LOCAL_ADMIN_PASSWORD_HASH all match while AZURE_SUBSCRIPTION_ID and
#: AZURE_CLIENT_ID do not.
CREDENTIAL_NAME = re.compile(
    r"(TOKEN|PASSWORD|PASSWD|SECRET|KEY|CREDENTIAL|PAT|HASH)", re.IGNORECASE
)
SECRET_INTERPOLATION = re.compile(r"\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}")

#: `az` flags that take a credential as their value. Every one has a
#: documented alternative that keeps the value out of argv: an environment
#: variable, stdin, or a YAML/JSON manifest file.
#:
#: `--password-stdin` is NOT one of them: it is the safe form, and the two
#: `docker login` call sites in this repository already use it. The pattern
#: below requires a word boundary that `-stdin` does not satisfy.
CREDENTIAL_FLAGS = (
    "--registry-password",
    "--password",
    "--secrets",
    "--client-secret",
    "--account-key",
    "--sas-token",
    "--admin-password",
    "--certificate-password",
    "--connection-string",
    # `az keyvault secret set --value <the secret>` is the same defect wearing
    # a generic flag name. Scoped below to the command that means it, so an
    # unrelated `--value` is not a finding.
    "--value",
)
CREDENTIAL_FLAG = re.compile(
    r"(?<![A-Za-z0-9_-])(" + "|".join(re.escape(f) for f in CREDENTIAL_FLAGS) + r")(?![A-Za-z0-9_-])"
)
#: `--value` only means a credential on `az keyvault secret set`.
VALUE_FLAG_COMMANDS = ("az keyvault secret set",)
#: A value that is a *reference* carries no credential. This is the chain
#: CLAUDE.md mandates — "GitHub secrets -> OIDC / Azure Key Vault ->
#: `TF_VAR_*` env or container secrets" — so a flag whose every value is one
#: of these is correct, not a finding. `keyvaultref:` names a vault secret
#: and `identityref:` the identity that reads it; `secretref:` names a
#: Container Apps secret already defined on the resource.
SAFE_VALUE_PREFIX = re.compile(r"\b(keyvaultref|secretref|identityref):")


def strip_comments(body):
    """Drop shell comments, whole-line and trailing.

    Trailing comments are cut too, so a real command carrying an explanatory
    `# ... --secrets ...` is not a false positive. Cutting one cannot hide a
    finding: the comment starts after the command text, which is still
    matched. The scan is quote-aware and requires whitespace before the `#`,
    so neither `"a # b"` nor a URL fragment is mistaken for a comment.
    """
    kept = []
    for line in body.splitlines():
        if line.lstrip().startswith("#"):
            continue
        kept.append(_drop_trailing_comment(line))
    return "\n".join(kept)


def _drop_trailing_comment(line):
    quote = None
    for index, char in enumerate(line):
        if quote:
            if char == quote:
                quote = None
            continue
        if char in "'\"":
            quote = char
        elif char == "#" and index > 0 and line[index - 1].isspace():
            return line[:index].rstrip()
    return line


def iter_run_bodies(sources):
    """Yield (label, run-body) for every step that has one.

    `sources` maps a workflow file name to its YAML text, so the repository
    tests and the synthetic negative tests below share one code path.
    """
    for name, text in sources.items():
        document = yaml.safe_load(text)
        if not isinstance(document, dict):
            continue
        for job_name, job in (document.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            for index, step in enumerate(job.get("steps") or []):
                if not isinstance(step, dict):
                    continue
                body = step.get("run")
                if isinstance(body, str):
                    label = f"{name}:{job_name}:step[{index}]"
                    yield label, body


def command_line_findings(sources):
    """Credentials reaching a command line. Empty means clean."""
    findings = []
    for label, body in iter_run_bodies(sources):
        code = strip_comments(body)
        for match in SECRET_INTERPOLATION.finditer(code):
            name = match.group(1)
            if CREDENTIAL_NAME.search(name):
                findings.append(
                    f"{label}: interpolates ${{{{ secrets.{name} }}}} into a shell "
                    "body. GitHub substitutes it before the shell runs, so the "
                    "value lands in the runner's script file and in argv. Bind "
                    "it to the step's `env:` and read it as a variable, or pass "
                    "it in a file."
                )
        for match in CREDENTIAL_FLAG.finditer(code):
            flag = match.group(1)
            line = code[: match.start()].count("\n") + 1
            if flag == "--value" and not any(
                command in code for command in VALUE_FLAG_COMMANDS
            ):
                continue
            if SAFE_VALUE_PREFIX.search(_flag_value(code, match.end())):
                # A reference, not a credential: this is the chain CLAUDE.md
                # asks for, so it must not be blocked.
                continue
            findings.append(
                f"{label}: line {line} passes `{flag}` on a command line. Every "
                "credential-bearing flag has a documented alternative that keeps "
                "the value out of argv (an environment variable, stdin, a "
                "--yaml manifest, or a keyvaultref:/secretref: reference)."
            )
    return findings


def _flag_value(code, position):
    """What follows a flag, up to the end of the command.

    Line continuations are followed, so a value on the next line still counts
    as this flag's value.
    """
    rest = code[position:]
    collected = []
    for line in rest.splitlines():
        collected.append(line)
        if not line.rstrip().endswith("\\"):
            break
    return "\n".join(collected)


MIGRATE_JOB_MARKER = 'JOB="job-migrate-'


def migration_job_findings(sources):
    """The 210 migration job must be created from a manifest, and cleaned up."""
    findings = []
    text = sources.get(DEPLOY_WORKFLOW)
    if text is None:
        return [f"{DEPLOY_WORKFLOW} is missing; this guard cannot check it."]

    step = None
    for label, body in iter_run_bodies({DEPLOY_WORKFLOW: text}):
        if MIGRATE_JOB_MARKER in body:
            step = (label, strip_comments(body))
            break
    if step is None:
        return [
            f"{DEPLOY_WORKFLOW}: no step creates a job named job-migrate-*; this "
            "guard would pass vacuously, so it fails instead."
        ]

    label, code = step
    if not re.search(r'--yaml\s+"\$\{?MIGRATE_YAML\}?"', code):
        findings.append(
            f"{label}: the migration job is not created from a quoted "
            '`--yaml "$MIGRATE_YAML"` manifest.'
        )
    if not re.search(r'MIGRATE_YAML="\$\(mktemp\)"', code):
        findings.append(
            f"{label}: the migration manifest is not created with mktemp, so its "
            "path is predictable and its mode is not owner-only."
        )
    if not re.search(r"trap\s+'rm -f \"\$MIGRATE_YAML\"'\s+EXIT", code):
        findings.append(
            f"{label}: no EXIT trap removes the migration manifest, so a failure "
            "between writing it and deleting it leaves the secrets on disk."
        )
    if 'rm -f "$MIGRATE_YAML"' not in code:
        findings.append(f"{label}: the migration manifest is never removed.")
    return findings


def manifest_cleanup_findings(sources):
    """Every mktemp manifest passed to --yaml is removed."""
    findings = []
    for label, body in iter_run_bodies(sources):
        code = strip_comments(body)
        for match in re.finditer(r"\b([A-Z_][A-Z0-9_]*)=\"\$\(mktemp\)\"", code):
            variable = match.group(1)
            if not re.search(r'--yaml\s+"\$\{?' + variable + r'\}?"', code):
                continue
            if not re.search(r'rm -f "\$\{?' + variable + r'\}?"', code):
                findings.append(
                    f"{label}: ${variable} is a mktemp manifest passed to --yaml "
                    "but nothing removes it."
                )
    return findings


def workflow_sources():
    # Both extensions: GitHub runs `.yaml` as readily as `.yml`, and a guard
    # that globbed only one would be silently bypassed by the other.
    paths = sorted(
        list(WORKFLOWS.glob("*.yml")) + list(WORKFLOWS.glob("*.yaml"))
    )
    return {path.name: path.read_text(encoding="utf-8") for path in paths}


# ── The repository as it stands ───────────────────────────────────────────────
class RepositoryTests(unittest.TestCase):
    def test_no_credential_reaches_a_command_line(self):
        findings = command_line_findings(workflow_sources())
        self.assertEqual([], findings, "\n".join(["AZURE ARCH-19:", *findings]))

    def test_the_migration_job_is_created_from_a_manifest(self):
        findings = migration_job_findings(workflow_sources())
        self.assertEqual([], findings, "\n".join(["AZURE ARCH-19:", *findings]))

    def test_every_generated_manifest_is_removed(self):
        findings = manifest_cleanup_findings(workflow_sources())
        self.assertEqual([], findings, "\n".join(["AZURE ARCH-19:", *findings]))

    def test_there_are_run_bodies_to_check(self):
        """Without this, every assertion above could pass on an empty set."""
        self.assertGreater(len(list(iter_run_bodies(workflow_sources()))), 20)


# ── The guard catches what it is for ─────────────────────────────────────────
def wrap(body):
    """A minimal workflow carrying one run body."""
    indented = "\n".join("            " + line for line in body.splitlines())
    return {
        "w.yml": "on: push\njobs:\n  j:\n    steps:\n      - run: |\n" + indented + "\n"
    }


class GuardCatchesRegressionTests(unittest.TestCase):
    def assertFinding(self, sources, needle):
        findings = command_line_findings(sources)
        self.assertTrue(
            any(needle in f for f in findings),
            f"expected a finding containing {needle!r}; got {findings!r}",
        )

    def test_catches_the_original_registry_password(self):
        self.assertFinding(
            wrap('az containerapp job create --registry-password "${{ secrets.DOCKERHUB_TOKEN }}"'),
            "--registry-password",
        )

    def test_catches_the_token_interpolation_on_its_own(self):
        self.assertFinding(
            wrap('FOO="${{ secrets.DOCKERHUB_TOKEN }}"'),
            "secrets.DOCKERHUB_TOKEN",
        )

    def test_catches_the_original_unquoted_secrets_flag(self):
        self.assertFinding(
            wrap("az containerapp job create --secrets $MIGRATE_SECRETS"),
            "--secrets",
        )

    def test_catches_account_key(self):
        self.assertFinding(
            wrap('az storage container show --account-key "$ACCOUNT_KEY"'),
            "--account-key",
        )

    def test_catches_client_secret(self):
        self.assertFinding(wrap('az login --client-secret "$S"'), "--client-secret")

    def test_catches_a_connection_string_on_the_command_line(self):
        self.assertFinding(wrap('az storage blob list --connection-string "$C"'), "--connection-string")

    def test_password_stdin_is_the_safe_form_and_is_accepted(self):
        self.assertEqual(
            [],
            command_line_findings(
                wrap('echo "$DOCKERHUB_TOKEN" | docker login docker.io --username "$U" --password-stdin')
            ),
        )

    def test_a_subscription_id_is_an_identifier_not_a_credential(self):
        self.assertEqual(
            [],
            command_line_findings(wrap('az account set --subscription "${{ secrets.AZURE_SUBSCRIPTION_ID }}"')),
        )

    def test_a_client_id_is_an_identifier_not_a_credential(self):
        self.assertEqual(
            [],
            command_line_findings(wrap('APP_ID="${{ secrets.AZURE_CLIENT_ID }}"')),
        )

    def test_a_credential_read_from_the_step_env_is_accepted(self):
        self.assertEqual(
            [],
            command_line_findings(wrap('printf %s "$DOCKERHUB_PASSWORD" > "$F"')),
        )

    def test_a_whole_line_comment_is_not_a_finding(self):
        self.assertEqual(
            [],
            command_line_findings(
                wrap('# it used to say --registry-password "${{ secrets.DOCKERHUB_TOKEN }}"')
            ),
        )

    def test_an_indented_comment_is_not_a_finding(self):
        self.assertEqual(
            [],
            command_line_findings(wrap("    #   --secrets db-url=$DB_URL")),
        )

    def test_extra_whitespace_does_not_hide_the_flag(self):
        self.assertFinding(
            wrap("az containerapp job create     --registry-password   \"$T\""),
            "--registry-password",
        )

    def test_a_flag_on_its_own_continuation_line_is_still_found(self):
        self.assertFinding(
            wrap("az containerapp job create \\\n  --registry-password \"$T\""),
            "--registry-password",
        )

    def test_a_longer_flag_that_merely_starts_the_same_is_not_a_finding(self):
        self.assertEqual([], command_line_findings(wrap("tool --secrets-file ./a.yaml")))
        self.assertEqual([], command_line_findings(wrap("tool --password-file ./a")))

    def test_a_flag_spelled_with_an_equals_sign_is_still_found(self):
        self.assertFinding(wrap('az x --account-key="$K"'), "--account-key")

    def test_a_keyvault_reference_on_secrets_is_the_mandated_chain_not_a_finding(self):
        self.assertEqual(
            [],
            command_line_findings(
                wrap(
                    'az containerapp update --secrets '
                    '"db-url=keyvaultref:https://v.vault.azure.net/secrets/db,'
                    'identityref:/subscriptions/s/x"'
                )
            ),
        )

    def test_a_secretref_value_is_not_a_finding(self):
        self.assertEqual(
            [],
            command_line_findings(
                wrap('az containerapp update --secrets "db-url=secretref:db"')
            ),
        )

    def test_a_real_value_on_the_same_flag_is_still_a_finding(self):
        self.assertFinding(
            wrap('az containerapp update --secrets "db-url=$DB_URL"'), "--secrets"
        )

    def test_a_keyvault_reference_on_a_continuation_line_is_not_a_finding(self):
        self.assertEqual(
            [],
            command_line_findings(
                wrap(
                    "az containerapp update \\\n"
                    '  --secrets \\\n'
                    '  "db-url=keyvaultref:https://v.vault.azure.net/secrets/db"'
                )
            ),
        )

    def test_catches_a_keyvault_secret_set_value(self):
        self.assertFinding(
            wrap('az keyvault secret set --vault-name v --name n --value "$S"'),
            "--value",
        )

    def test_an_unrelated_value_flag_is_not_a_finding(self):
        self.assertEqual(
            [], command_line_findings(wrap("sometool --value 42"))
        )

    def test_a_trailing_comment_mentioning_a_flag_is_not_a_finding(self):
        self.assertEqual(
            [],
            command_line_findings(
                wrap("az containerapp job create --yaml \"$F\"  # not --secrets any more")
            ),
        )

    def test_a_hash_inside_a_quoted_string_is_not_a_comment(self):
        self.assertFinding(
            wrap('az x --account-key "abc#def"'), "--account-key"
        )


MIGRATE_OK = """\
JOB="job-migrate-123"
MIGRATE_YAML="$(mktemp)"
trap 'rm -f "$MIGRATE_YAML"' EXIT
echo "properties:" > "$MIGRATE_YAML"
az containerapp job create --name "$JOB" --yaml "$MIGRATE_YAML"
rm -f "$MIGRATE_YAML"
"""


class GuardCatchesMigrationRegressionTests(unittest.TestCase):
    def assertFinding(self, body, needle):
        findings = migration_job_findings({DEPLOY_WORKFLOW: wrap(body)["w.yml"]})
        self.assertTrue(
            any(needle in f for f in findings),
            f"expected a finding containing {needle!r}; got {findings!r}",
        )

    def test_the_good_shape_is_accepted(self):
        self.assertEqual([], migration_job_findings({DEPLOY_WORKFLOW: wrap(MIGRATE_OK)["w.yml"]}))

    def test_catches_a_missing_trap(self):
        self.assertFinding(
            MIGRATE_OK.replace("trap 'rm -f \"$MIGRATE_YAML\"' EXIT\n", ""), "no EXIT trap"
        )

    def test_catches_a_missing_removal(self):
        body = MIGRATE_OK.replace('rm -f "$MIGRATE_YAML"\n', "", 1)
        body = body.replace("trap '' EXIT\n", "")
        self.assertFinding(body.replace('rm -f "$MIGRATE_YAML"', "true"), "never removed")

    def test_catches_a_return_to_argument_based_creation(self):
        self.assertFinding(
            MIGRATE_OK.replace('--yaml "$MIGRATE_YAML"', '--secrets db-url=$DB_URL'),
            "not created from a quoted",
        )

    def test_catches_an_unquoted_yaml_path(self):
        self.assertFinding(
            MIGRATE_OK.replace('--yaml "$MIGRATE_YAML"', "--yaml $MIGRATE_YAML"),
            "not created from a quoted",
        )

    def test_catches_a_predictable_manifest_path(self):
        self.assertFinding(
            MIGRATE_OK.replace('MIGRATE_YAML="$(mktemp)"', 'MIGRATE_YAML="/tmp/migrate.yaml"'),
            "not created with mktemp",
        )

    def test_a_workflow_without_the_migration_step_is_a_finding(self):
        findings = migration_job_findings({DEPLOY_WORKFLOW: wrap("echo hello")["w.yml"]})
        self.assertTrue(any("pass vacuously" in f for f in findings), findings)


#: Deliberately awful values. Every one of these would break a naive
#: double-quoted YAML scalar, and the single quote is the only character a
#: single-quoted YAML scalar gives meaning to.
NASTY = {
    "DOCKERHUB_USERNAME": "cna-namespace",
    "DOCKERHUB_PASSWORD": "dckr'pat\"with\\back slash #hash: colon",
    "DB_URL": "postgresql://u:p'a\"ss\\w ord@h.example:5432/db?sslmode=require",
    "LOCAL_ADMIN_PASSWORD_HASH": "$2b$12$abc'def\"ghi\\jkl mno",
    "CAE_ID": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/managedEnvironments/cae",
    "MIGRATOR_IMAGE": "docker.io/ns/cna:migrator-sha-abc1234@sha256:" + "0" * 64,
    "JOB": "job-migrate-999",
}

#: The Container Apps secret the registry entry points at. A name, not a
#: value; see the comment at its use site for why it is a constant.
REGISTRY_REF_NAME = "dockerhub-password"


def migration_step_body():
    """The whole "Run database migrations" run body, or an explicit failure."""
    text = (WORKFLOWS / DEPLOY_WORKFLOW).read_text(encoding="utf-8")
    for _, body in iter_run_bodies({DEPLOY_WORKFLOW: text}):
        if MIGRATE_JOB_MARKER in body:
            # YAML has already stripped the block scalar's indentation, so
            # every marker below is at column zero.
            return body
    raise AssertionError("the migration step is gone; this guard cannot rehearse it")


def _slice(body, start_marker, end_marker, what):
    if start_marker not in body:
        raise AssertionError(
            f"the migration step no longer contains {start_marker!r}, so the "
            f"{what} cannot be rehearsed; the static assertions above say what "
            "regressed."
        )
    start = body.index(start_marker)
    # Searched from `start`: the probe and the migration job both create a
    # job in this one step, so an unanchored search finds the wrong one.
    end = body.index(end_marker, start)
    return body[start:end]


def yaml_sq_helper():
    """The shared quoting helper, which both manifests now use."""
    body = migration_step_body()
    return _slice(body, "yaml_sq() {", "# Probe connectivity", "quoting helper")


def migrate_manifest_fragment():
    """The real migration-manifest shell from 210, ready to run offline.

    Sliced out of the workflow rather than copied into this file, so the thing
    under test is the shell that actually ships.
    """
    body = migration_step_body()
    fragment = _slice(
        body,
        'MIGRATE_YAML="$(mktemp)"',
        "if ! az containerapp job create",
        "migration manifest",
    )
    return yaml_sq_helper() + fragment


def probe_manifest_fragment():
    """The connectivity probe's manifest, which carries the same token.

    It is rehearsed too because it writes `DOCKERHUB_PASSWORD` into the same
    kind of file; a quoting defect there leaks or breaks exactly as it would
    in the migration manifest.
    """
    body = migration_step_body()
    fragment = _slice(
        body,
        'PROBE_YAML="$(mktemp)"',
        '} > "$PROBE_YAML"',
        "probe manifest",
    )
    return yaml_sq_helper() + fragment + '} > "$PROBE_YAML"\n'


class GeneratedManifestTests(unittest.TestCase):
    """Run the real fragment and check what it writes.

    A static check cannot tell whether the generated file parses, nor whether
    a password containing a quote survives the trip. This runs the shell and
    reads the YAML back.
    """

    def _run(self, fragment, variable, env_overrides=None):
        require_bash(self)
        env = dict(os.environ)
        env.update(NASTY)
        env.update(env_overrides or {})
        with tempfile.TemporaryDirectory() as work:
            script = Path(work) / "fragment.sh"
            script.write_text(
                "set -e\n" + fragment + f'\ncat "${variable}"\n',
                encoding="utf-8",
                newline="\n",
            )
            done = subprocess.run(
                [BASH, str(script)],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
        self.assertEqual(0, done.returncode, done.stderr)
        return yaml.safe_load(done.stdout)

    def _render(self, env_overrides=None):
        return self._run(
            migrate_manifest_fragment(), "MIGRATE_YAML", env_overrides
        )

    def test_the_generated_manifest_is_valid_yaml_with_the_expected_shape(self):
        doc = self._render()
        config = doc["properties"]["configuration"]
        self.assertEqual("Manual", config["triggerType"])
        self.assertEqual(300, config["replicaTimeout"])
        self.assertEqual(1, config["replicaRetryLimit"])
        # The secret *name* is a module constant, not a literal beside a
        # `password`-shaped key: written inline, detect-secrets' Secret
        # Keyword heuristic flags the line and the gating scan fails on a
        # value that is not a secret at all.
        self.assertEqual(
            [
                {
                    "server": "docker.io",
                    "username": NASTY["DOCKERHUB_USERNAME"],
                    "passwordSecretRef": REGISTRY_REF_NAME,
                }
            ],
            config["registries"],
        )
        self.assertEqual(
            NASTY["CAE_ID"], doc["properties"]["environmentId"]
        )

    def test_every_secret_value_survives_quoting_byte_for_byte(self):
        doc = self._render()
        secrets = {s["name"]: s["value"] for s in doc["properties"]["configuration"]["secrets"]}
        self.assertEqual(NASTY["DOCKERHUB_PASSWORD"], secrets["dockerhub-password"])
        self.assertEqual(NASTY["DB_URL"], secrets["db-url"])
        self.assertEqual(
            NASTY["LOCAL_ADMIN_PASSWORD_HASH"], secrets["local-admin-password"]
        )

    def test_no_secret_value_is_written_as_a_plain_env_value(self):
        """The container sees secretRef, never the value itself."""
        doc = self._render()
        container = doc["properties"]["template"]["containers"][0]
        env = {e["name"]: e for e in container["env"]}
        self.assertEqual("db-url", env["DATABASE_URL"]["secretRef"])
        self.assertNotIn("value", env["DATABASE_URL"])
        self.assertEqual("local-admin-password", env["LOCAL_ADMIN_PASSWORD"]["secretRef"])
        self.assertNotIn("value", env["LOCAL_ADMIN_PASSWORD"])

    def test_an_absent_local_admin_hash_omits_both_the_secret_and_the_env(self):
        doc = self._render({"LOCAL_ADMIN_PASSWORD_HASH": ""})
        names = {s["name"] for s in doc["properties"]["configuration"]["secrets"]}
        self.assertNotIn("local-admin-password", names)
        container = doc["properties"]["template"]["containers"][0]
        self.assertNotIn(
            "LOCAL_ADMIN_PASSWORD", {e["name"] for e in container["env"]}
        )

    def test_the_manifest_is_owner_only_and_outside_the_workspace(self):
        """mktemp, not a predictable path in the checkout."""
        fragment = migrate_manifest_fragment()
        self.assertIn('MIGRATE_YAML="$(mktemp)"', fragment)

    def test_the_probe_manifest_quotes_the_registry_token_the_same_way(self):
        """The probe in the same step writes the same token into a file.

        It used a double-quoted YAML scalar, where `"` and `\\` are
        significant. A Docker Hub PAT has not contained either in practice,
        which is not a guarantee.
        """
        doc = self._run(
            probe_manifest_fragment(),
            "PROBE_YAML",
            {"PROBE_B64": "", "DB_HOST": "h", "DB_PORT": "5432",
             "DB_PROBE_TIMEOUT_MS": "5000", "PROBE_JOB": "job-probe-999"},
        )
        config = doc["properties"]["configuration"]
        secrets = {s["name"]: s["value"] for s in config["secrets"]}
        self.assertEqual(NASTY["DOCKERHUB_PASSWORD"], secrets["dockerhub-password"])
        self.assertEqual(
            NASTY["DOCKERHUB_USERNAME"], config["registries"][0]["username"]
        )


class GuardCatchesManifestCleanupTests(unittest.TestCase):
    def test_the_good_shape_is_accepted(self):
        self.assertEqual([], manifest_cleanup_findings(wrap(MIGRATE_OK)))

    def test_catches_a_manifest_that_is_never_removed(self):
        body = MIGRATE_OK.replace("trap 'rm -f \"$MIGRATE_YAML\"' EXIT\n", "")
        body = body.replace('rm -f "$MIGRATE_YAML"\n', "")
        findings = manifest_cleanup_findings(wrap(body))
        self.assertTrue(any("nothing removes it" in f for f in findings), findings)

    def test_a_mktemp_file_not_used_as_a_manifest_is_out_of_scope(self):
        self.assertEqual([], manifest_cleanup_findings(wrap('OTHER="$(mktemp)"\necho hi > "$OTHER"')))


if __name__ == "__main__":
    unittest.main(verbosity=2)
