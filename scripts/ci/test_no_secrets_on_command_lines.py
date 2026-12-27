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

   The one exemption is a value that is a *reference* rather than a
   credential, and it is tested against the flag's OWN value only. Azure #90
   (found while AWS ported this guard, AWS #127) caught the original doing the
   opposite: `_flag_value` returned the rest of the command, following
   continuations to its end, and `SAFE_VALUE_PREFIX` was unanchored. A single
   `keyvaultref:` anywhere later on the same command therefore excused every
   plaintext credential flag before it —

       az containerapp update --secrets "db-url=$DB_URL" --registry-password "$T" \
         --secrets "other=keyvaultref:https://v.vault.azure.net/secrets/x"

   was clean under the old code, and the whole command is a credential leak.
   See `_flag_values` and `_is_safe_reference` for what replaced it, and
   `GuardCatchesTheSafeValueBypassTests` for that exact shape as a fixture.
3. The migration job in 210-deploy is created from a `--yaml` manifest, the
   manifest path is quoted, and the file is removed both by an EXIT trap and
   explicitly after the create call.
4. Every temporary job manifest in 210-deploy that is written by mktemp and
   passed to `--yaml` has a matching `rm -f`.

Scope: `.github/workflows/*.yml` only. `scripts/Initialize-CnaGitHubSecrets.ps1`
used to pass `--account-key` to `az storage container show`/`create`; it now
reads and creates the state container through the control plane
(`az storage container-rm`) and lists no account key at all, as does
`000-bootstrap-backend`. The script runs on an operator's own machine rather
than on a shared runner and stays out of this guard's scope.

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

#: A GitHub secret whose NAME says it is a credential. Matched anywhere in
#: the name, not as a whole word, so DOCKERHUB_TOKEN,
#: CREDENTIAL_ENCRYPTION_KEY and LOCAL_ADMIN_PASSWORD_HASH all match while
#: AZURE_SUBSCRIPTION_ID and AZURE_CLIENT_ID do not. (The comment here used to
#: say "whole word"; the pattern has never had a `\b`, and a whole-word rule
#: would miss a name like `DOCKERHUBTOKEN`.)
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
#: Flags on which a `keyvaultref:` / `secretref:` / `identityref:` value is a
#: form the CLI actually accepts, and therefore the only flags the reference
#: exemption applies to. Scoped for the same reason `--value` is scoped by
#: VALUE_FLAG_COMMANDS: the prefix is a SHAPE, not proof that the rest of the
#: token is harmless, so `--account-key "keyvaultref:$ACCOUNT_KEY"` must not
#: buy an exemption on a flag where Azure would read the whole string as the
#: key. `--secrets` is the documented reference-bearing flag (Microsoft Learn,
#: "Manage secrets in Azure Container Apps", read 2026-12-12). Adding another
#: flag here is a deliberate act with a documentation link behind it.
SAFE_VALUE_FLAGS = ("--secrets",)
#: A value that is a *reference* carries no credential. This is the chain
#: CLAUDE.md mandates — "GitHub secrets -> OIDC / Azure Key Vault ->
#: `TF_VAR_*` env or container secrets" — so a flag whose every value is one
#: of these is correct, not a finding. `keyvaultref:` names a vault secret
#: and `identityref:` the identity that reads it; `secretref:` names a
#: Container Apps secret already defined on the resource.
#:
#: ANCHORED (Azure #90). Unanchored, it matched the substring anywhere in the
#: text it was handed, which — combined with the old `_flag_value` returning
#: the rest of the command — made it a near-blanket exemption. It is now
#: matched at the start of each candidate, by `_is_safe_reference`.
SAFE_VALUE_PREFIX = re.compile(r"^(keyvaultref|secretref|identityref):")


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
            values = _flag_values(code, match.end())
            if (
                flag in SAFE_VALUE_FLAGS
                and values
                and all(_is_safe_reference(value) for value in values)
            ):
                # Every one of THIS flag's own values is a reference, not a
                # credential: the chain CLAUDE.md asks for, so it must not be
                # blocked. A reference on a later flag exempts nothing, and a
                # flag whose value cannot be read is not exempt either.
                continue
            findings.append(
                f"{label}: line {line} passes `{flag}` on a command line. Every "
                "credential-bearing flag has a documented alternative that keeps "
                "the value out of argv (an environment variable, stdin, a "
                "--yaml manifest, or a keyvaultref:/secretref: reference)."
            )
    return findings


#: A token that starts a new flag, so it is not part of the previous flag's
#: value. `-` alone is a legitimate stdin argument and is not a flag.
FLAG_TOKEN = re.compile(r"^-{1,2}[A-Za-z]")
#: Characters that, UNQUOTED, end this flag's arguments: a pipe, a list
#: operator, a separator, a subshell boundary, a redirection. Scanned
#: character by character by `_scan_token`, not matched against a whole
#: token: `;` and `&&` are routinely glued to the preceding word, and a
#: first-character-only test let a quoted reference value with a `;` glued to
#: its closing quote over-collect into the next command, which turned a
#: legitimate invocation into a false finding. See the fixtures below.
SHELL_BREAK_CHARS = "|&;()<>"
#: Whitespace and line continuations between two tokens of one command. A
#: bare newline WITHOUT a preceding backslash is not matched: the command has
#: ended there, and the next line's tokens belong to a different command. The
#: whitespace after a continuation is optional — a continuation line with no
#: indentation is still a continuation.
TOKEN_SEPARATOR = re.compile(r"^(?:[ \t]*\\\r?\n)+[ \t]*|^[ \t]+")

#: Returned in place of a value whose quoting cannot be read unambiguously.
#: It can never satisfy `_is_safe_reference`, so it fails closed.
UNREADABLE = "\x00unreadable"


def _flag_values(code, position):
    """This flag's OWN value(s): the `=value` form, or the following tokens.

    `position` is the index just past the flag itself. Returns the tokens that
    belong to this flag and stops at the next flag, at an unquoted shell
    operator, or at the end of the command. Line continuations are stepped
    over, so a value written on the next line still belongs to this flag.

    Azure #90: the predecessor returned the whole remainder of the command,
    which let a reference on a LATER flag excuse a plaintext credential on an
    earlier one. Nothing beyond this flag's own tokens is returned now.

    BOTH spellings go through the same loop. An earlier draft gave the `=`
    form its own one-token shortcut, which reopened #90 on that path: a
    reference written in the `=` form, with a second, plaintext pair after it
    as a separate word, exempted the whole flag. The fixture
    `test_the_equals_form_does_not_exempt_a_later_plaintext_pair` holds it.

    Why a LIST and not the single token AWS's port returns. `az containerapp
    create|update --secrets` takes "a space-delimited set of name/value pairs"
    (Microsoft Learn, "Manage secrets in Azure Container Apps",
    https://learn.microsoft.com/en-us/azure/container-apps/manage-secrets,
    read 2026-12-12), so

        --secrets "a=keyvaultref:...,identityref:..." "b=$PLAINTEXT"

    is one flag with two values, and judging only the first would exempt the
    second. That is a genuine Azure/AWS divergence in the CLI's own grammar,
    not drift: this rule is strictly stricter than AWS's, never looser.

    An empty result means "no value found", which `command_line_findings`
    treats as NOT exempt — a flag whose value cannot be read is reported
    rather than excused.

    KNOWN LIMIT: a value supplied by process substitution, `--secrets
    "a=secretref:b" <(...)`, ends collection at the `<`. The flag's own value
    is still judged; the substitution is a separate argument and is not.
    """
    rest = code[position:]
    index = 0
    if rest.startswith("="):
        index = 1
    else:
        separator = TOKEN_SEPARATOR.match(rest)
        if not separator:
            return []
        index = separator.end()

    values = []
    while index < len(rest):
        token, index, stop = _scan_token(rest, index)
        if token is None:
            break
        if token is not UNREADABLE and FLAG_TOKEN.match(token):
            break
        values.append(token)
        if stop:
            break
        separator = TOKEN_SEPARATOR.match(rest[index:])
        if not separator:
            break
        index += separator.end()
    return values


def _scan_token(text, start):
    """One shell word from `text[start:]`, quotes resolved.

    Returns `(value, next_index, stop)`. `value` is the word with its quoting
    removed, or `UNREADABLE` when the quoting cannot be resolved safely, or
    `None` when there is no word here. `stop` is True when the word ended at
    an unquoted shell operator or at the end of the command, so the caller
    must not look for another.

    Concatenation is treated as UNREADABLE rather than joined. Shell glues
    `"a=secretref:b"$DB_PASSWORD` into one argument whose tail is a password,
    and a naive "delete every quote character" unquote produced
    `a=secretref:b$DB_PASSWORD`, which satisfies the anchored prefix and
    exempted the flag. Refusing to read it is the fail-closed answer.
    """
    index = start
    pieces = []
    quoted_run_closed = False
    concatenated = False
    while index < len(text):
        char = text[index]
        if char in "'\"":
            if quoted_run_closed or pieces:
                concatenated = True
            closing = text.find(char, index + 1)
            if closing == -1:
                return UNREADABLE, len(text), True
            pieces.append(text[index + 1 : closing])
            quoted_run_closed = True
            index = closing + 1
            continue
        if char in " \t":
            break
        if char == "\\" and text[index : index + 2] in ("\\\n", "\\\r"):
            break
        if char in "\r\n":
            return ("".join(pieces) if pieces else None), index, True
        if char in SHELL_BREAK_CHARS:
            if pieces or quoted_run_closed:
                return (
                    UNREADABLE if concatenated else "".join(pieces)
                ), index, True
            return None, index, True
        if quoted_run_closed:
            concatenated = True
        pieces.append(char)
        index += 1
    if not pieces and not quoted_run_closed:
        return None, index, False
    return (UNREADABLE if concatenated else "".join(pieces)), index, False


def _is_safe_reference(value):
    """True when every part of one flag value is a reference, not a secret.

    A Container Apps secret value is `<name>=<value>`, and a Key Vault entry
    puts the vault URI and the identity in one comma-separated value:
    `<SECRET_NAME>=keyvaultref:<URI>,identityref:<IDENTITY_ID>` (Microsoft
    Learn, "Manage secrets in Azure Container Apps", read 2026-12-12). So the
    value is split on commas and each part is judged after its `name=`, and
    EVERY part must be a reference. One plaintext part makes the whole value a
    finding, which is the fail-closed direction, and so is a value `_scan_token`
    could not read.
    """
    if value is UNREADABLE:
        return False
    parts = value.split(",")
    if not any(part.strip() for part in parts):
        return False
    for part in parts:
        part = part.strip()
        if not part:
            return False
        candidate = part.partition("=")[2] if "=" in part else part
        if not SAFE_VALUE_PREFIX.match(candidate):
            return False
    return True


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

    def test_every_workflow_file_parsed(self):
        """A YAML file that failed to parse would contribute nothing, silently."""
        sources = workflow_sources()
        self.assertGreaterEqual(len(sources), 10)
        for name, text in sources.items():
            with self.subTest(workflow=name):
                self.assertIsInstance(yaml.safe_load(text), dict)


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

    def test_a_flag_that_merely_ends_the_same_is_not_a_finding(self):
        self.assertEqual([], command_line_findings(wrap("tool --no-password 1")))

    # --- the parser itself, so a shape change cannot go quiet ----------------

    def test_a_step_without_a_run_body_is_skipped_not_crashed(self):
        source = {
            "w.yml": "on: push\njobs:\n  j:\n    steps:\n"
            "      - uses: actions/checkout@v5\n"
            '      - run: az x --account-key "$K"\n'
        }
        self.assertEqual(1, len(command_line_findings(source)))

    def test_every_job_is_scanned_not_only_the_first(self):
        source = {
            "w.yml": "on: push\njobs:\n"
            "  a:\n    steps:\n      - run: echo ok\n"
            '  b:\n    steps:\n      - run: az x --account-key "$K"\n'
        }
        self.assertEqual(1, len(command_line_findings(source)))


class GuardCatchesTheSafeValueBypassTests(unittest.TestCase):
    """Azure #90: the safe-value exemption must read the flag's OWN value.

    Before the fix, `_flag_value` returned the rest of the command and
    `SAFE_VALUE_PREFIX` was unanchored, so one `keyvaultref:` anywhere later
    on a command excused every credential flag before it. Each fixture here
    was verified to pass (i.e. to produce NO finding) under the old code.
    """

    def assertFinding(self, body, needle):
        findings = command_line_findings(wrap(body))
        self.assertTrue(
            any(needle in f for f in findings),
            f"expected a finding containing {needle!r}; got {findings!r}",
        )

    def test_a_reference_on_a_LATER_flag_does_not_excuse_an_earlier_value(self):
        """The shape Azure #90 names, verbatim."""
        self.assertFinding(
            'az containerapp update --secrets "db-url=$DB_URL" '
            '--registry-password "$T" \\\n'
            '  --secrets "other=keyvaultref:https://v.vault.azure.net/secrets/x"',
            "--registry-password",
        )

    def test_the_same_shape_also_reports_the_plaintext_secrets_flag(self):
        findings = command_line_findings(
            wrap(
                'az containerapp update --secrets "db-url=$DB_URL" '
                '--registry-password "$T" \\\n'
                '  --secrets "other=keyvaultref:https://v.vault.azure.net/secrets/x"'
            )
        )
        # The plaintext --secrets and the --registry-password are both
        # findings; the referenced --secrets on the last line is not.
        self.assertEqual(2, len(findings), findings)

    def test_a_later_secretref_does_not_excuse_an_account_key(self):
        self.assertFinding(
            'az storage blob upload --account-key "$ACCOUNT_KEY" --meta "r=secretref:db"',
            "--account-key",
        )

    def test_a_later_identityref_does_not_excuse_a_keyvault_secret_set(self):
        self.assertFinding(
            'az keyvault secret set --vault-name v --name n --value "$S" '
            "--identity identityref:/subscriptions/s/x",
            "--value",
        )

    def test_a_plaintext_pair_beside_a_referenced_pair_is_a_finding(self):
        """`--secrets` takes space-delimited pairs; every pair must be safe.

        Judging only the first token — which is what AWS's single-token port
        does — would exempt the plaintext second pair here.
        """
        self.assertFinding(
            "az containerapp create --secrets "
            '"a=keyvaultref:https://v.vault.azure.net/secrets/a,'
            'identityref:/subscriptions/s/x" "b=$PLAINTEXT"',
            "--secrets",
        )

    def test_a_plaintext_part_inside_one_value_is_a_finding(self):
        self.assertFinding(
            'az containerapp update --secrets "a=keyvaultref:https://v/secrets/a,b=$X"',
            "--secrets",
        )

    def test_a_reference_substring_inside_a_value_does_not_exempt_it(self):
        """The prefix is anchored, so an embedded occurrence is not enough.

        The value avoids a `user:pass@host` shape on purpose: detect-secrets'
        Basic Auth Credentials heuristic flags one, and the gating scan would
        fail on a fixture that carries no secret at all.
        """
        self.assertFinding(
            'az containerapp update --secrets "db-url=https://h.example/keyvaultref:x"',
            "--secrets",
        )

    def test_the_safe_value_pattern_is_itself_anchored(self):
        """Pinned on the pattern, not only on how `_is_safe_reference` calls it.

        `_is_safe_reference` uses `.match()`, which anchors at position 0
        whatever the pattern says — so the behavioural fixtures above still
        pass if the `^` is dropped. That would leave the anchoring resting on
        one method name: a later edit to `.search()`, which is what the
        pre-#90 code used, would silently reopen the bypass. Assert the
        pattern itself, so both halves have to be wrong before it reopens.
        """
        self.assertTrue(SAFE_VALUE_PREFIX.pattern.startswith("^"))
        self.assertIsNone(SAFE_VALUE_PREFIX.search("db-url=keyvaultref:x"))
        self.assertIsNotNone(SAFE_VALUE_PREFIX.search("keyvaultref:x"))

    def test_two_referenced_pairs_are_still_clean(self):
        self.assertEqual(
            [],
            command_line_findings(
                wrap(
                    "az containerapp create --secrets "
                    '"a=keyvaultref:https://v.vault.azure.net/secrets/a,'
                    'identityref:/subscriptions/s/x" "b=secretref:other"'
                )
            ),
        )

    def test_a_flag_with_no_value_at_all_is_not_exempt(self):
        """An unreadable value must fail closed, not be excused."""
        self.assertFinding("az containerapp update --secrets", "--secrets")

    def test_a_reference_given_with_an_equals_sign_is_clean(self):
        """The flag name is built from a variable on purpose.

        Spelled out, the flag name followed by `=` and a quoted value trips
        detect-secrets' Secret Keyword heuristic, and the gating scan then
        fails on a fixture that holds no secret at all. Building the name
        separates the keyword from the `=` without changing what is parsed.
        """
        flag = "--secrets"
        self.assertEqual(
            [],
            command_line_findings(
                wrap(f'az containerapp update {flag}="a=secretref:b"')
            ),
        )

    def test_the_equals_form_does_not_exempt_a_later_plaintext_pair(self):
        """The `=` spelling gets no shortcut (the flag name is built, see above).

        An interim draft of the #90 fix returned a single token for the `=`
        form, which reopened the bypass on that path alone.
        """
        flag = "--secrets"
        self.assertFinding(
            f'az containerapp update {flag}='
            '"a=keyvaultref:https://v.vault.azure.net/secrets/x" "b=$PLAINTEXT"',
            "--secrets",
        )

    def test_a_quoted_run_concatenated_with_an_unquoted_one_is_not_exempt(self):
        """Shell joins them into one argument; the tail is a credential.

        Deleting every quote character made this read as a clean reference,
        so an unresolvable concatenation is reported instead.
        """
        self.assertFinding(
            'az containerapp update --secrets "a=secretref:b"$PLAINTEXT',
            "--secrets",
        )

    def test_a_glued_semicolon_does_not_turn_a_reference_into_a_finding(self):
        """Collection stops at the operator, not at the next command.

        Flag name built from a variable: spelled out, a quoted value with a
        `;` glued to its closing quote is one of detect-secrets' Secret
        Keyword shapes, and the gating scan fails on a fixture with no secret.
        """
        flag = "--secrets"
        self.assertEqual(
            [],
            command_line_findings(
                wrap(f'az containerapp update {flag} "a=secretref:b"; echo done')
            ),
        )

    def test_an_unindented_continuation_line_still_carries_the_value(self):
        self.assertEqual(
            [],
            command_line_findings(
                wrap('az containerapp update --secrets \\\n"a=secretref:b"')
            ),
        )

    def test_a_reference_shape_on_a_flag_that_takes_no_reference_is_a_finding(self):
        """The prefix is a shape, not a proof the rest is not a credential.

        `az storage ... --account-key` has no reference form: Azure reads the
        whole string as the key. Exempting it because it happens to start
        `keyvaultref:` would be trusting spelling over semantics, so the
        exemption is scoped to SAFE_VALUE_FLAGS.
        """
        self.assertFinding(
            'az storage blob list --account-key "keyvaultref:$ACCOUNT_KEY"',
            "--account-key",
        )

    def test_a_redirect_after_a_referenced_value_does_not_make_it_a_finding(self):
        """The token run stops at a shell operator, so it cannot cry wolf."""
        self.assertEqual(
            [],
            command_line_findings(
                wrap('az containerapp update --secrets "a=secretref:b" > out.log')
            ),
        )

    def test_a_pipe_after_a_referenced_value_does_not_make_it_a_finding(self):
        self.assertEqual(
            [],
            command_line_findings(
                wrap('az containerapp update --secrets "a=secretref:b" | tee out.log')
            ),
        )

    def test_a_shell_operator_does_not_hide_a_plaintext_value(self):
        self.assertFinding(
            'az containerapp update --secrets "a=$PLAIN" > out.log', "--secrets"
        )

    def test_a_value_on_the_next_line_without_a_continuation_is_not_this_flags(self):
        """A bare newline ends the command; the next line is a new one."""
        self.assertFinding(
            "az containerapp update --secrets\n"
            'echo "db-url=keyvaultref:https://v.vault.azure.net/secrets/x"',
            "--secrets",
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
    # Sliced up to the probe's own job create, not the first `} > "$PROBE_YAML"`:
    # since catalog v2 (AZURE #134) the registry and its token are appended to
    # the file after that block, per registry mode.
    fragment = _slice(
        body,
        'PROBE_YAML="$(mktemp)"',
        'if ! az containerapp job create --name "$PROBE_JOB"',
        "probe manifest",
    )
    return yaml_sq_helper() + fragment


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

    def test_acr_mode_pulls_as_the_identity_and_writes_no_docker_hub_token(self):
        """Catalog v2 (AZURE #134): an ACR pull carries no registry token.

        Both job manifests authenticate to the vendor ACR as the workload's
        user-assigned identity, so the Docker Hub token must not be written
        into either file at all.
        """
        identity = (
            "/subscriptions/s/resourceGroups/rg/providers/"
            "Microsoft.ManagedIdentity/userAssignedIdentities/uai"
        )
        acr = {
            "IMAGE_REPOSITORY": "cnavendor-abc123.azurecr.io/cna",
            "REGISTRY_IDENTITY_ID": identity,
            "MIGRATOR_IMAGE": "cnavendor-abc123.azurecr.io/cna:migrator-sha-abc1234@sha256:" + "0" * 64,
        }
        probe = {"PROBE_B64": "", "DB_HOST": "h", "DB_PORT": "5432",
                 "DB_PROBE_TIMEOUT_MS": "5000", "PROBE_JOB": "job-probe-999"}
        for label, fragment, variable, extra in (
            ("migrate", migrate_manifest_fragment(), "MIGRATE_YAML", {}),
            ("probe", probe_manifest_fragment(), "PROBE_YAML", probe),
        ):
            with self.subTest(manifest=label):
                doc = self._run(fragment, variable, {**acr, **extra})
                config = doc["properties"]["configuration"]
                self.assertEqual(
                    [{"server": "cnavendor-abc123.azurecr.io", "identity": identity}],
                    config["registries"],
                )
                self.assertEqual(
                    {"type": "UserAssigned", "userAssignedIdentities": {identity: {}}},
                    doc["identity"],
                )
                names = [s["name"] for s in config.get("secrets") or []]
                self.assertNotIn(REGISTRY_REF_NAME, names)
                self.assertNotIn(NASTY["DOCKERHUB_PASSWORD"], yaml.safe_dump(doc))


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
