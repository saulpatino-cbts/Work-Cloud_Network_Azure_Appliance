"""bash and Terraform must accept and refuse the same runtime-secret values.

Issue #147 put the same rules in two languages: scripts/ci/runtime_secret_rules.sh
(sourced by 100 and validate_client_config.sh, which 210 runs first) and a
`validation` block on three sensitive variables in every workload root. If the
two disagree, 210 passes its bash gate and then fails at plan, which is
`continue-on-error` there, leaving a half-finished release. bash counted bytes
and Terraform counts characters, so 17 x "é" passed one and failed the other
until both required printable ASCII.

Two layers, both required:

* STATIC: every workload root carries the same condition for each variable,
  and each condition contains the bash file's placeholder regex, ASCII class,
  key regex and length bounds. Runs everywhere.
* EXECUTED: one fixture list goes through `runtime_secret_problem` in bash and
  through every root's conditions in `terraform console` (locals only: no
  provider, no backend, no state), and the accept/refuse verdicts must match
  the expected ones in both. Needs `terraform` on PATH; skipped without it
  unless CNA_REQUIRE_TERRAFORM=1, which 300-validate sets.

Each layer carries a mutation self-test that proves it goes red when a root or
the bash file drifts.
"""

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_container_apps_private_origin import block_body, workload_mains  # noqa: E402
from tf_source import ROOT, code_lines, read  # noqa: E402

RULES = ROOT / "scripts" / "ci" / "runtime_secret_rules.sh"
VARIABLES = ("postgres_admin_password", "nextauth_secret", "credential_encryption_key")
REQUIRE_TERRAFORM = os.environ.get("CNA_REQUIRE_TERRAFORM") == "1"
# Resolved through PATH explicitly: on Windows a bare "bash" handed to
# CreateProcess finds System32's WSL launcher first, which drops arguments.
BASH = shutil.which("bash")


def bash_name(variable):
    return "CNA_" + variable.upper()


def bash_constants(text):
    found = dict(re.findall(r"^RUNTIME_SECRET_([A-Z_]+)='([^']*)'$", text, re.M))
    for key in ("PLACEHOLDER_REGEX", "ASCII_REGEX", "KEY_REGEX"):
        if key not in found:
            raise AssertionError("runtime_secret_rules.sh no longer defines RUNTIME_SECRET_%s" % key)
    return found


def conditions(text):
    """{variable: condition expression} for the three variables in `text`."""
    lines = code_lines(text)
    result = {}
    for variable in VARIABLES:
        body = block_body(lines, r'^\s*variable\s+"%s"\s*\{' % variable)
        if body is None:
            raise AssertionError("variable %r is not declared" % variable)
        found = [
            line.split("=", 1)[1].strip()
            for line in body
            if re.match(r"^\s*condition\s*=", line)
        ]
        if len(found) != 1:
            raise AssertionError("variable %r must carry exactly one condition, found %d" % (variable, len(found)))
        result[variable] = found[0]
    return result


def static_problems(rules_text, roots):
    """Every way `roots` ({label: variables.tf text}) disagrees with `rules_text`."""
    constants = bash_constants(rules_text)
    problems = []
    parsed = {label: conditions(text) for label, text in roots.items()}
    labels = sorted(parsed)
    for variable in VARIABLES:
        first = parsed[labels[0]][variable]
        for label in labels[1:]:
            if parsed[label][variable] != first:
                problems.append("%s: %s differs from %s" % (variable, label, labels[0]))
        for label in labels:
            condition = parsed[label][variable]
            ref = "var." + variable
            required = [
                'can(regex("%s", %s))' % (constants["ASCII_REGEX"], ref),
                '!can(regex("%s", lower(%s)))' % (constants["PLACEHOLDER_REGEX"], ref),
            ]
            if variable == "postgres_admin_password":
                required += ["length(%s) >= 8" % ref, "length(%s) <= 128" % ref, "]) >= 3"]
            elif variable == "nextauth_secret":
                required += ["length(%s) >= 32" % ref]
            else:
                required += ['can(regex("%s", %s))' % (constants["KEY_REGEX"], ref)]
            for needle in required:
                if needle not in condition:
                    problems.append("%s in %s lacks %s" % (variable, label, needle))
    for needle in (
        "${#value} < 8 || ${#value} > 128",
        "classes < 3",
        "${#value} < 32",
        'local LC_ALL=C name="$1"',
        '=~ $RUNTIME_SECRET_ASCII_REGEX',
        '=~ $RUNTIME_SECRET_PLACEHOLDER_REGEX',
        '=~ $RUNTIME_SECRET_KEY_REGEX',
    ):
        if needle not in rules_text:
            problems.append("runtime_secret_rules.sh lacks %s" % needle)
    return problems


def roots():
    found = {}
    for path in workload_mains():
        variables = path.parent / "variables.tf"
        found[str(variables.relative_to(ROOT)).replace("\\", "/")] = read(variables)
    if len(found) < 2:
        raise AssertionError("parity needs at least two workload roots: %r" % sorted(found))
    return found


def _key(length):
    return base64.b64encode(bytes(range(length))).decode("ascii")


# (value, {variable: expected to pass}). A variable missing from the mapping is
# expected to be refused. Values are built, not written out, so no fixture reads
# as a credential.
_MIXED = "Aa1" + "x" * 5
FIXTURES = [
    ("", {}),
    (_MIXED, {"postgres_admin_password": True}),
    (_MIXED[:-1], {}),
    ("Aa1" + "x" * 125, {"postgres_admin_password": True, "nextauth_secret": True}),
    ("Aa1" + "x" * 126, {"nextauth_secret": True}),
    ("a" * 8 + "1", {}),
    ("Aa1 xxxx", {}),
    (_MIXED + "\n", {}),
    ("\t" + _MIXED, {}),
    ("\u00e9" * 17, {}),
    ("A\u00e91xxxxx", {}),
    ("x" * 32, {"nextauth_secret": True}),
    ("x" * 31, {}),
    ("x" * 31 + "\u00e9", {}),
    ("x" * 32 + "\x7f", {}),
    ("~!" * 16, {"nextauth_secret": True}),
    ("Aa1~" * 8, {"postgres_admin_password": True, "nextauth_secret": True}),
    (_key(32), {"postgres_admin_password": True, "nextauth_secret": True, "credential_encryption_key": True}),
    ("A" * 43 + "=", {"nextauth_secret": True, "credential_encryption_key": True}),
    (_key(32) + "\n", {}),
    (_key(31), {"postgres_admin_password": True, "nextauth_secret": True}),
    ("PLACEHOLDER-" + "Aa1" * 10, {}),
    ("Aa1" * 10 + "ChangeMe", {}),
    ("Aa1" * 10 + "change_me", {}),
    ("Aa1" * 10 + "Replace-Me", {}),
    ("none", {}),
    ("your-secret", {}),
]


def bash_verdicts(rules_path):
    """{(variable, index): passed} from runtime_secret_problem in bash."""
    payload = bytearray()
    for index, (value, _) in enumerate(FIXTURES):
        for variable in VARIABLES:
            payload += ("%s\0%d\0" % (bash_name(variable), index)).encode("ascii")
            payload += value.encode("utf-8") + b"\0"
    script = (
        'source "$1"\n'
        'while IFS= read -r -d "" name && IFS= read -r -d "" index && IFS= read -r -d "" sample; do\n'
        '  problem="$(runtime_secret_problem "$name" sample)"\n'
        '  if [[ -z "$problem" ]]; then echo "$name $index pass"; else echo "$name $index fail"; fi\n'
        "done\n"
    )
    result = subprocess.run(
        [BASH, "-c", script, "parity", str(rules_path).replace("\\", "/")],
        input=bytes(payload),
        capture_output=True,
        check=True,
    )
    verdicts = {}
    for line in result.stdout.decode("ascii").splitlines():
        name, index, outcome = line.split()
        variable = name[len("CNA_"):].lower()
        verdicts[(variable, int(index))] = outcome == "pass"
    return verdicts


def terraform_verdicts(condition_map):
    """{(variable, index): passed} from the conditions, evaluated by Terraform."""
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        (work / "samples.json").write_text(
            json.dumps([value for value, _ in FIXTURES]), encoding="utf-8", newline="\n"
        )
        results = []
        for variable in VARIABLES:
            expression = condition_map[variable].replace("var." + variable, "v")
            if "var." in expression:
                raise AssertionError("%s's condition reads another variable: %s" % (variable, expression))
            results.append("    %s = [for v in local.samples : %s]" % (variable, expression))
        (work / "main.tf").write_text(
            "locals {\n"
            '  samples = jsondecode(file("${path.module}/samples.json"))\n'
            "  results = {\n" + "\n".join(results) + "\n  }\n}\n",
            encoding="utf-8",
            newline="\n",
        )
        result = subprocess.run(
            ["terraform", "console"],
            cwd=work,
            input="jsonencode(local.results)\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if result.returncode != 0:
            raise AssertionError("terraform console failed: %s" % result.stderr)
        decoded = json.loads(json.loads(result.stdout.strip()))
    return {
        (variable, index): bool(passed)
        for variable in VARIABLES
        for index, passed in enumerate(decoded[variable])
    }


def expected_verdicts():
    return {
        (variable, index): bool(expected.get(variable, False))
        for index, (_, expected) in enumerate(FIXTURES)
        for variable in VARIABLES
    }


def disagreements(left, right):
    return sorted(
        "%s fixture %d (%r): %s vs %s" % (variable, index, FIXTURES[index][0], left[(variable, index)], right[(variable, index)])
        for (variable, index) in left
        if left[(variable, index)] != right[(variable, index)]
    )


class StaticParityTests(unittest.TestCase):
    def test_every_root_matches_the_bash_rules(self):
        problems = static_problems(read(RULES), roots())
        self.assertEqual(problems, [], "\n".join(problems))

    def test_the_static_check_goes_red_on_drift(self):
        rules_text = read(RULES)
        current = roots()
        labels = sorted(current)
        mutations = {
            "one root lowers a length": (rules_text, {**current, labels[-1]: current[labels[-1]].replace(
                "length(var.nextauth_secret) >= 32", "length(var.nextauth_secret) >= 31")}),
            "one root drops the ASCII rule": (rules_text, {**current, labels[0]: current[labels[0]].replace(
                'can(regex("^[!-~]+$", var.postgres_admin_password)) && ', "")}),
            "bash widens the ASCII class": (rules_text.replace(
                "RUNTIME_SECRET_ASCII_REGEX='^[!-~]+$'", "RUNTIME_SECRET_ASCII_REGEX='^[ -~]+$'"), current),
            "bash narrows the placeholder list": (rules_text.replace("|replace[-_]me'", "'"), current),
            "bash stops using C locale": (rules_text.replace("local LC_ALL=C name=", "local name="), current),
        }
        for name, (mutated_rules, mutated_roots) in mutations.items():
            with self.subTest(mutation=name):
                self.assertNotEqual(mutated_rules + "".join(mutated_roots.values()),
                                    rules_text + "".join(current.values()),
                                    "the mutation did not change anything; update its anchor")
                self.assertTrue(static_problems(mutated_rules, mutated_roots), name)


class ExecutedParityTests(unittest.TestCase):
    def setUp(self):
        if BASH is None:
            self.fail("no bash on PATH")
        if shutil.which("terraform") is None:
            if REQUIRE_TERRAFORM:
                self.fail("terraform is not on PATH and CNA_REQUIRE_TERRAFORM=1")
            self.skipTest("terraform is not on PATH")

    def test_bash_and_every_root_agree_with_the_expected_verdicts(self):
        expected = expected_verdicts()
        bash = bash_verdicts(RULES)
        self.assertEqual(disagreements(expected, bash), [], "bash disagrees with the expected verdicts")
        for label, text in roots().items():
            with self.subTest(root=label):
                terraform = terraform_verdicts(conditions(text))
                self.assertEqual(disagreements(bash, terraform), [], "bash and %s disagree" % label)

    def test_the_executed_check_goes_red_without_the_ascii_rule(self):
        label, text = sorted(roots().items())[0]
        mutated = conditions(text)
        mutated["nextauth_secret"] = mutated["nextauth_secret"].replace(
            'can(regex("^[!-~]+$", var.nextauth_secret)) && ', ""
        )
        self.assertNotEqual(mutated, conditions(text))
        found = disagreements(expected_verdicts(), terraform_verdicts(mutated))
        self.assertTrue(any("nextauth_secret" in line for line in found), found)

    def test_the_executed_check_goes_red_when_bash_counts_bytes_again(self):
        with tempfile.TemporaryDirectory() as directory:
            mutated = Path(directory) / "rules.sh"
            mutated.write_text(
                read(RULES).replace("RUNTIME_SECRET_ASCII_REGEX='^[!-~]+$'", "RUNTIME_SECRET_ASCII_REGEX='.'"),
                encoding="utf-8",
                newline="\n",
            )
            found = disagreements(expected_verdicts(), bash_verdicts(mutated))
        self.assertTrue(any("\u00e9" in line or "\\xe9" in line for line in found), found)


if __name__ == "__main__":
    unittest.main()
