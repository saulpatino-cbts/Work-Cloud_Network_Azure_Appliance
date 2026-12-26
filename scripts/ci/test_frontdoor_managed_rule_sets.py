"""Offline guard: every Front Door managed rule-set identifier is published.

Board issue #75, the Azure half of the class the sibling appliance calls
ARCH-26/ARCH-27. A Front Door WAF managed rule set is named by two strings
Microsoft publishes and this repository does not choose:

    managed_rule {
      type    = "Microsoft_DefaultRuleSet"
      version = "2.2"
    }

Nothing in the tree resolved them before this guard existed:

  * the azurerm provider validates both with `StringIsNotEmpty` and nothing
    more (provider source,
    internal/services/cdn/resources/cdn_frontdoor_firewall_policy/r_schema.go,
    read 2026-12-12), so `terraform validate` accepts any two strings;
  * there is no data source in azurerm that lists managed rule set
    definitions. The only Front Door firewall data source,
    `azurerm_cdn_frontdoor_firewall_policy`, reads an EXISTING policy and
    exposes name, mode, SKU, cookie lifetimes, redirect URL and endpoints --
    no rule sets at all (its page and the provider's website/docs/d listing,
    read 2026-12-12). The service-side catalogue exists only behind
    `Get-AzFrontDoorWafManagedRuleSetDefinition`. So the ARCH-26 remedy of
    moving the value onto a data source is unavailable here at any provider
    version, and this offline guard is the whole of the protection;
  * no environment of this appliance has ever been deployed, so nothing has
    ever exercised the values.

A WRONG VALUE WAS FOUND. The module carried `type = "DefaultRuleSet"` with
`version = "1.0"` from the beginning. That pair is not merely old: Microsoft's
support policy page gives DRS 1.2, 1.1 and 1.0 a "New policy creation end
date" of June 1, 2026, so after that date it cannot create a policy at all.
The first `terraform apply` of the Front Door stack would have been rejected.
It is now `Microsoft_DefaultRuleSet` / `2.2`.

What this file asserts:

1. Every rule-set type token anywhere under infra/terraform is one this
   repository has verified against a named Microsoft Learn page. Deny by
   value, like the sibling's ARCH-26 guard: the token does not have to be
   assigned to an attribute this guard knows, or assigned at all. It only has
   to be there. A second rule set added tomorrow under any local name,
   variable default, module argument, map entry, .tfvars file or template is
   seen.

2. A near-miss sweep on top of that, because `Microsoft_DefaultRuleset` reads
   as correct to a human and does not exist. Anything shaped like a rule-set
   type in any case, with any separator, that is not exactly a known one is a
   finding.

3. Every `type`/`version` pair reaching a `managed_rule` block as a literal is
   a published PAIR -- and one that can still create a policy today. The
   second half is what catches the defect above, and it is a function of the
   date, deliberately: a pair whose new-policy-creation date has passed stops
   being acceptable on that date whether or not anybody is watching.

4. local.frontdoor_default_rule_set holds exactly the verified pair, and each
   of its two attributes carries, in the comment block directly above it, the
   label of the page that value was quoted from -- not merely a URL somewhere
   in the file, which a second entry would satisfy for free.

5. The absent plan-time lookup stays documented for exactly as long as it is
   real: if a data source whose name mentions a managed rule set ever appears
   in the tree, the "no data source" note must be gone and the pair must come
   from the lookup instead.

Adding a rule set means adding it to KNOWN_RULE_SETS with the Microsoft page
it came from. That is the whole point: a new identifier enters the repository
only alongside its citation.

What this does NOT cover, stated so nobody mistakes the silence for safety:

  * rule IDs and rule GROUP names inside a rule set (`920450`,
    `PROTOCOL-ENFORCEMENT`), used by overrides and exceptions. Same failure
    mode, different class, a different source page per version; the tree
    holds none today.
  * `exclusion.match_variable` and `operator`. The provider DOES validate
    these with an allow-list, so a wrong one fails at `terraform validate`
    rather than at apply -- a different and already-closed risk.
  * built-in role definition names such as "Storage Blob Data Contributor",
    Azure-published literals of the same class that azurerm resolves at
    apply. Inventoried in the pull request for issue #75 and left as separate
    work: a `data "azurerm_role_definition"` lookup would move them to plan
    time, which is a change to four modules.
  * diagnostic category names -- already resolved at plan time through
    `data.azurerm_monitor_diagnostic_categories` in modules/observability, so
    they are not exposed to this failure at all.
  * a value that never appears as a literal: built by `format`/`join`, or
    supplied at apply time to a variable with no default. The workflows are
    swept for the same tokens because `210-deploy.yml` passes many `-var=`
    arguments, but a value originating outside the repository is beyond any
    offline check.

No Terraform, no Azure, no network: the Python standard library reading the
tree as text.
"""

import datetime
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tf_source import read  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
WORKFLOWS_DIR = ROOT / ".github" / "workflows"
SECURITY_DIR = TERRAFORM_DIR / "modules" / "security"
SECURITY_LOCALS = SECURITY_DIR / "locals.tf"
SECURITY_MAIN = SECURITY_DIR / "main.tf"

#: The date every value below was read off its page. Recorded, not inferred.
VERIFIED_ON = datetime.date(2026, 12, 12)

SUPPORT_DOC = (
    "https://learn.microsoft.com/en-us/azure/web-application-firewall/"
    "ruleset-support-policy"
)
UPGRADE_DOC = (
    "https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/"
    "upgrade-ruleset-version"
)
BOT_DOC = (
    "https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/"
    "waf-front-door-policy-configure-bot-protection"
)

#: Each page's short label, as a comment beside a value must spell it.
PAGE_LABELS = {
    SUPPORT_DOC: "support policy page",
    UPGRADE_DOC: "DRS upgrade page",
    BOT_DOC: "bot protection page",
}

#: (type, version) -> (page it was quoted from, what that page says about it,
#: the date after which Microsoft stops accepting the pair in a NEW policy, or
#: None when the page defines none).
#:
#: Read off the pages on 2026-12-12. The Front Door pivot of the support
#: policy page, "Ruleset support schedule":
#:
#:   Default rulesets -- DRS 2.2 (February 2026, Supported, no end date
#:   defined), DRS 2.1 (October 2023, Supported), DRS 2.0 (August 2021,
#:   Supported), and one row covering "DRS 1.2 DRS 1.1 DRS 1.0" with
#:   "New policy creation end date: June 1, 2026" and "End of support for
#:   existing policies: March 26, 2027".
#:
#:   Bot management ruleset -- Bot Management 1.1 (October 2024, Supported)
#:   and Bot Management 1.0 (July 2021, Supported).
#:
#: The TYPE that goes with each version is not on that page. It is on the DRS
#: upgrade page, verbatim: "On Front Door, the current ruleset type is
#: `DefaultRuleSet` (DRS 1.0) or `Microsoft_DefaultRuleSet` (DRS 1.1 and
#: later)." The bot type string is on the bot protection page, in its CLI
#: (`--type Microsoft_BotManagerRuleSet --version 1.0`) and Bicep
#: (`ruleSetType: 'Microsoft_BotManagerRuleSet'`) examples.
KNOWN_RULE_SETS = {
    ("DefaultRuleSet", "1.0"): (
        UPGRADE_DOC,
        "DRS 1.0, the only version that uses the bare DefaultRuleSet type",
        datetime.date(2026, 6, 1),
    ),
    ("Microsoft_DefaultRuleSet", "1.1"): (
        SUPPORT_DOC,
        "DRS 1.1, in the same end-of-creation row as 1.0 and 1.2",
        datetime.date(2026, 6, 1),
    ),
    ("Microsoft_DefaultRuleSet", "1.2"): (
        SUPPORT_DOC,
        "DRS 1.2, in the same end-of-creation row as 1.0 and 1.1",
        datetime.date(2026, 6, 1),
    ),
    ("Microsoft_DefaultRuleSet", "2.0"): (
        SUPPORT_DOC,
        "DRS 2.0, August 2021, Supported (N-2)",
        None,
    ),
    ("Microsoft_DefaultRuleSet", "2.1"): (
        SUPPORT_DOC,
        "DRS 2.1, October 2023, Supported (N-1)",
        None,
    ),
    ("Microsoft_DefaultRuleSet", "2.2"): (
        UPGRADE_DOC,
        "DRS 2.2, February 2026, the latest version (N)",
        None,
    ),
    ("Microsoft_BotManagerRuleSet", "1.0"): (
        BOT_DOC,
        "Bot Management 1.0, July 2021, Supported",
        None,
    ),
    ("Microsoft_BotManagerRuleSet", "1.1"): (
        SUPPORT_DOC,
        "Bot Management 1.1, October 2024, Supported",
        None,
    ),
}

#: Type strings this repository recognises. Derived, never written out twice.
#: `BotProtection`/`preview-0.1` is deliberately absent: azurerm documents the
#: type, Microsoft's support policy lists Bot Management 0.1 as
#: "Preview version - not supported", and no Microsoft Front Door page this
#: guard could cite gives the pair. If it is ever wanted it needs a citation
#: like everything else, not an exception.
KNOWN_TYPES = frozenset(rule_set_type for rule_set_type, _ in KNOWN_RULE_SETS)

#: What local.frontdoor_default_rule_set must hold. Changing the deployed rule
#: set is a security change, not a refactor, so this moves deliberately.
EXPECTED_TYPE = "Microsoft_DefaultRuleSet"
EXPECTED_VERSION = "2.2"

#: Which page each half of the deployed pair was quoted from. They are not
#: the same page and saying they were would be a false citation: the TYPE
#: string is stated only on the DRS upgrade page ("the current ruleset type is
#: `DefaultRuleSet` (DRS 1.0) or `Microsoft_DefaultRuleSet` (DRS 1.1 and
#: later)"), while whether a VERSION can still be used is stated only in the
#: support policy page's schedule table.
ATTRIBUTE_SOURCE = {"type": UPGRADE_DOC, "version": SUPPORT_DOC}

#: A rule-set type in its published shape, anchored on the `RuleSet` suffix
#: every one of them ends with, so it is found wherever it sits: in a quoted
#: literal, inside an interpolation, in a comment, in JSON. The trailing
#: lookahead keeps it off `ManagedRuleSetDefinition`, the PowerShell cmdlet
#: name quoted in the module.
RULE_SET_TYPE = re.compile(
    r"(?<![A-Za-z0-9_])(?:Microsoft_)?[A-Za-z0-9]+RuleSet(?![A-Za-z0-9_])"
)

#: Looser than RULE_SET_TYPE, because the type string is itself hand-typed and
#: a rule anchored only on the correct shape is blind to exactly the typo this
#: guard is for. Case-insensitive, tolerant of `_` or `-` between the words.
#:
#: It is not looser than that, deliberately. It requires one unbroken
#: identifier, which is what a type string is and what prose is not: "Default
#: Rule Set (DRS)", "managed rule set", the block name `managed_rule` and the
#: ARM attribute `ruleSetVersion` all break the run and are correctly ignored.
#: A sweep that fired on every sentence containing "rule set" gets switched
#: off.
NEAR_MISS = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:microsoft[_-]?)?"
    r"(?:default|bot[_-]?manager|bot[_-]?protection)[_-]?rule[_-]?set"
    r"(?![A-Za-z0-9_])"
)

MANAGED_RULE_HEAD = re.compile(r"\bmanaged_rule\b[^\n{]*\{")
ATTRIBUTE = re.compile(r'(?m)^\s*(?P<name>type|version)\s*=\s*"(?P<value>[^"]*)"')
#: A data source whose name reaches for a managed rule set. None exists in
#: azurerm today; the moment one does, the "no data source" note has to go.
MANAGED_RULE_DATA_SOURCE = re.compile(
    r'data\s+"[A-Za-z0-9_]*managed_rule[A-Za-z0-9_]*"'
)

#: Deliberately WIDER than `tf_source.terraform_files()`, which returns `.tf`
#: alone. A rule-set identifier can be written in a `.tfvars` default or a
#: `.tftpl` template as easily as in HCL, and this sweep has to see all of
#: them. `.tf.json` is listed for the same reason even though
#: `test_terraform_source_integrity.py` refuses the form outright: the two
#: belong to different guards, and this one must not go quiet if that refusal
#: is ever relaxed. The shared reader is still used for READING
#: (`tf_source.read`, which normalises line endings); only discovery is local,
#: and `test_terraform_source_integrity.py` is what makes that visible.
TERRAFORM_SUFFIXES = (".tf", ".tf.json", ".tfvars", ".tfvars.json", ".tftpl")


def terraform_files():
    return sorted(
        path
        for path in TERRAFORM_DIR.rglob("*")
        if path.is_file()
        and ".terraform" not in path.parts
        and path.name.endswith(TERRAFORM_SUFFIXES)
    )


def workflow_files():
    return sorted(WORKFLOWS_DIR.glob("*.yml")) + sorted(WORKFLOWS_DIR.glob("*.yaml"))


def _normalise(token):
    """A near-miss token reduced to the identity a correct value would have."""
    return re.sub(r"[_-]", "", token).lower()


KNOWN_NORMALISED = {_normalise(name): name for name in KNOWN_TYPES}


def audit_type_literals(text):
    """Every rule-set type token the repository has not verified.

    Deny by value. The token does not have to be assigned to anything.
    """
    findings = []
    for match in RULE_SET_TYPE.finditer(text):
        token = match.group(0)
        if token in KNOWN_TYPES:
            continue
        findings.append(
            f"the Front Door managed rule-set type {token!r} is not one this "
            "repository has verified. Read it off the Microsoft Learn pages "
            f"({UPGRADE_DOC} / {BOT_DOC}) and add it to KNOWN_RULE_SETS, with "
            "its version and the page it came from"
        )
    return findings


def audit_near_misses(text):
    """Anything reaching for a rule-set type that is not exactly one.

    This is the half of the sweep that survives the type string itself being
    typed wrong, which a shape-anchored rule cannot see.
    """
    findings = []
    for match in NEAR_MISS.finditer(text):
        token = match.group(0)
        if token in KNOWN_TYPES:
            continue
        correct = KNOWN_NORMALISED.get(_normalise(token))
        hint = (
            f" Microsoft publishes it as {correct!r}, exactly: the "
            "capitalisation and the underscore are part of the value."
            if correct
            else f" Check it against {UPGRADE_DOC} or {BOT_DOC} and add the "
            "verbatim value to KNOWN_RULE_SETS with its page."
        )
        findings.append(
            f"{token!r} looks like a Front Door managed rule-set type but is "
            "not one this repository has verified." + hint
        )
    return findings


def _block_body(text, open_brace):
    """The text between `open_brace` and its matching `}`.

    A brace counter, not a non-greedy regex: a nested `exclusion { ... }`
    placed before `type` would truncate a regex-matched body and the value
    would never be examined. This module's own block has seven of them.
    """
    depth = 0
    for index in range(open_brace, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace + 1 : index]
    return text[open_brace + 1 :]


def _without_nested_blocks(body):
    """`body` with every nested `{ ... }` removed, braces and all.

    Only the managed rule set's OWN attributes are left, so an exclusion
    block's attributes cannot be mistaken for the rule set's.
    """
    out = []
    depth = 0
    for character in body:
        if character == "{":
            depth += 1
        elif character == "}":
            depth = max(0, depth - 1)
        elif depth == 0:
            out.append(character)
    return "".join(out)


def managed_rule_pairs(text):
    """The literal (type, version) of every `managed_rule` block.

    An attribute given by an expression -- local.frontdoor_default_rule_set.type
    -- yields None for that half, and a pair holding a None is not judged
    here: the locals audit judges it instead.
    """
    pairs = []
    for head in MANAGED_RULE_HEAD.finditer(text):
        body = _without_nested_blocks(_block_body(text, head.end() - 1))
        found = {
            match.group("name"): match.group("value")
            for match in ATTRIBUTE.finditer(body)
        }
        pairs.append((found.get("type"), found.get("version")))
    return pairs


def audit_rule_set_pair(rule_set_type, version, today):
    """Is this exact pair published, and can it still create a policy?"""
    findings = []
    entry = KNOWN_RULE_SETS.get((rule_set_type, version))
    if entry is None:
        findings.append(
            f"the managed rule set {rule_set_type!r} version {version!r} is not "
            "a pair this repository has verified. The type and the version are "
            "not independent -- the bare 'DefaultRuleSet' type exists only for "
            "DRS 1.0 -- so both must be read off the page together. Add the "
            f"pair to KNOWN_RULE_SETS with its page, or correct it against "
            f"{SUPPORT_DOC}"
        )
        return findings
    _source, what, creation_ends = entry
    if creation_ends is not None and today >= creation_ends:
        findings.append(
            f"{rule_set_type!r} version {version!r} ({what}) can no longer be "
            "used to create a WAF policy: Microsoft's new-policy-creation date "
            f"for it was {creation_ends.isoformat()} and today is "
            f"{today.isoformat()}. Nothing in Terraform resolves this value, so "
            f"the apply that creates the policy is where it fails. See "
            f"{SUPPORT_DOC}"
        )
    return findings


def _comment_block_above(lines, index):
    """The contiguous run of comment lines immediately above `lines[index]`."""
    collected = []
    position = index - 1
    while position >= 0 and lines[position].strip().startswith("#"):
        collected.append(lines[position].strip())
        position -= 1
    return list(reversed(collected))


def audit_locals_citations(text):
    """The locals block holds the verified pair and cites it, per attribute.

    The citation has to be PER ATTRIBUTE, not merely present in the file. A
    file-wide "is this URL somewhere in the text" check is satisfied for free
    the moment one citation exists, so a second rule set would need no new
    citation at all -- exactly the thing issue #75 asks to make impossible.
    """
    findings = []
    lines = text.splitlines()
    seen = {}
    for index, line in enumerate(lines):
        match = re.match(r'\s*(type|version)\s*=\s*"([^"]*)"', line)
        if not match:
            continue
        name, value = match.group(1), match.group(2)
        seen[name] = value
        pair = (
            value if name == "type" else EXPECTED_TYPE,
            value if name == "version" else EXPECTED_VERSION,
        )
        if KNOWN_RULE_SETS.get(pair) is None:
            # The pair audit reports the unverified value itself.
            continue
        source = ATTRIBUTE_SOURCE[name]
        expected_label = PAGE_LABELS[source]
        comment = " ".join(_comment_block_above(lines, index))
        if not comment:
            findings.append(
                f"{name} = {value!r} has no comment above it. Each value must "
                f"carry the page it was quoted from -- {expected_label}, {source}"
            )
            continue
        named = sorted({label for label in PAGE_LABELS.values() if label in comment})
        if named != [expected_label]:
            findings.append(
                f"{name} = {value!r} carries a comment naming "
                f"{named or 'no Microsoft page'} -- it must name the "
                f"{expected_label} ({source}) and no other"
            )
        if source not in text:
            findings.append(
                f"{name} = {value!r} is cited as the {expected_label} but that "
                f"page's URL ({source}) does not appear in the file, so a "
                "reader cannot follow the citation"
            )
    if seen.get("type") != EXPECTED_TYPE or seen.get("version") != EXPECTED_VERSION:
        findings.append(
            f"local.frontdoor_default_rule_set declares {seen}, expected type "
            f"{EXPECTED_TYPE!r} and version {EXPECTED_VERSION!r}. Changing the "
            "deployed rule set is a security change: move EXPECTED_TYPE and "
            "EXPECTED_VERSION deliberately, with the new pair cited in "
            "KNOWN_RULE_SETS"
        )
    return findings


# -- Tests over the real tree -------------------------------------------------
class RepositoryTests(unittest.TestCase):
    def test_every_rule_set_type_in_the_tree_is_one_this_repository_verified(self):
        files = terraform_files()
        self.assertTrue(files, f"no Terraform source found under {TERRAFORM_DIR}")
        for path in files:
            findings = audit_type_literals(read(path))
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))

    def test_nothing_in_the_tree_near_misses_a_rule_set_type(self):
        for path in terraform_files():
            findings = audit_near_misses(read(path))
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))

    def test_no_rule_set_type_hides_in_a_workflow(self):
        # The one realistic evasion a Terraform-only sweep cannot see: a
        # variable with NO default, fed by `-var=` from a workflow.
        # 210-deploy.yml is already this repository's established way of
        # getting a value into Terraform.
        paths = workflow_files()
        self.assertTrue(paths, "no workflows found")
        for path in paths:
            text = read(path)
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(audit_type_literals(text), [])
                self.assertEqual(audit_near_misses(text), [])

    def test_every_managed_rule_block_names_a_pair_that_can_create_a_policy(self):
        today = datetime.date.today()
        for path in terraform_files():
            text = read(path)
            for rule_set_type, version in managed_rule_pairs(text):
                if rule_set_type is None or version is None:
                    continue
                findings = audit_rule_set_pair(rule_set_type, version, today)
                with self.subTest(
                    file=path.relative_to(ROOT).as_posix(), type=rule_set_type
                ):
                    self.assertEqual(findings, [], "\n".join(findings))

    def test_the_module_has_exactly_one_managed_rule_block(self):
        # The pair audit and the locals audit between them cover one block. A
        # second one would need its own cited entry in both.
        pairs = managed_rule_pairs(read(SECURITY_MAIN))
        self.assertEqual(
            len(pairs),
            1,
            "the security module no longer has exactly one managed_rule block; "
            "every new one needs its own cited pair",
        )

    def test_the_managed_rule_block_takes_its_pair_from_the_cited_locals(self):
        text = read(SECURITY_MAIN)
        head = MANAGED_RULE_HEAD.search(text)
        self.assertIsNotNone(head, "the security module has no managed_rule block")
        body = _without_nested_blocks(_block_body(text, head.end() - 1))
        for attribute in ("type", "version"):
            with self.subTest(attribute=attribute):
                self.assertRegex(
                    body,
                    rf"{attribute}\s*=\s*local\.frontdoor_default_rule_set\.{attribute}",
                    f"managed_rule.{attribute} must come from the cited locals "
                    "block, so the value and its citation cannot be separated",
                )

    def test_the_locals_block_is_the_verified_pair_and_cites_its_sources(self):
        findings = audit_locals_citations(read(SECURITY_LOCALS))
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_verified_pair_can_still_create_a_policy_today(self):
        # The assertion the defect would have failed, stated directly. It is a
        # function of the date, so a pair that becomes uncreatable while
        # nobody is looking fails the build on the day it does.
        findings = audit_rule_set_pair(
            EXPECTED_TYPE, EXPECTED_VERSION, datetime.date.today()
        )
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_guard_reads_the_file_that_holds_the_pair(self):
        # If the locals move, this guard must move with them rather than pass
        # over a file that no longer declares anything.
        text = read(SECURITY_LOCALS)
        self.assertIn("frontdoor_default_rule_set", text)
        self.assertRegex(text, r'type\s*=\s*"')
        self.assertRegex(text, r'version\s*=\s*"')

    def test_the_sweep_reads_every_terraform_source_form(self):
        suffixes = {path.suffix for path in terraform_files()}
        self.assertIn(".tf", suffixes)
        on_disk = {
            path.name
            for path in TERRAFORM_DIR.rglob("*")
            if path.is_file()
            and ".terraform" not in path.parts
            and path.name.endswith(TERRAFORM_SUFFIXES)
        }
        self.assertEqual(on_disk, {path.name for path in terraform_files()})

    def test_the_absent_plan_time_lookup_is_documented_until_it_exists(self):
        """No azurerm data source lists managed rule set definitions.

        The sibling appliance could move its CloudFront policy IDs onto data
        sources so a wrong one fails at plan. That remedy is unavailable
        here, so the pair stays an apply-time value and this guard is the
        whole of the protection -- and the module has to SAY so, or the next
        change re-attempts it.

        The other half: a documented gap that silently stays a gap after it
        becomes fixable is the failure mode. The moment a data source whose
        name mentions a managed rule set appears anywhere in the tree, the
        note is no longer true and the pair must come from it.
        """
        locals_text = read(SECURITY_LOCALS)
        tree = "".join(read(path) for path in terraform_files())
        if MANAGED_RULE_DATA_SOURCE.search(tree):
            self.assertRegex(
                locals_text,
                r"data\.[A-Za-z0-9_]*managed_rule",
                "a managed-rule data source now exists in the tree, so the "
                "pair must be read FROM it and the 'no data source' note in "
                "locals.tf must go",
            )
            return
        for required in (
            "StringIsNotEmpty",
            "azurerm_cdn_frontdoor_firewall_policy",
            "no data source",
        ):
            with self.subTest(mentions=required):
                self.assertIn(
                    required,
                    locals_text,
                    "locals.tf must explain why the rule set identifiers are "
                    "not resolved at plan: that the provider only checks they "
                    "are non-empty, and that no data source exposes the "
                    "catalogue. Without that the next change re-attempts it",
                )

    def test_the_table_is_internally_consistent(self):
        for (rule_set_type, version), (source, what, ends) in KNOWN_RULE_SETS.items():
            with self.subTest(rule_set=f"{rule_set_type} {version}"):
                self.assertRegex(
                    rule_set_type, r"\A(?:Microsoft_)?[A-Za-z0-9]+RuleSet\Z"
                )
                self.assertRegex(version, r"\A\d+\.\d+\Z")
                self.assertIn(source, PAGE_LABELS, "cite one of the recorded pages")
                self.assertTrue(source.startswith("https://learn.microsoft.com/"))
                self.assertTrue(what)
                self.assertIsInstance(ends, (datetime.date, type(None)))
        self.assertIn(
            (EXPECTED_TYPE, EXPECTED_VERSION),
            KNOWN_RULE_SETS,
            "the pair the module deploys must carry a citation",
        )
        for attribute, source in ATTRIBUTE_SOURCE.items():
            with self.subTest(attribute=attribute):
                self.assertIn(source, PAGE_LABELS)
        self.assertLessEqual(
            VERIFIED_ON,
            datetime.date.today(),
            "the verification date cannot be in the future",
        )

    def test_optional_frontdoor_dns_zone_is_inert_when_unset(self):
        variables = read(SECURITY_DIR / "variables.tf")
        main = read(SECURITY_MAIN)
        variable = re.search(
            r'variable\s+"frontdoor_custom_domain_dns_zone_id"\s*\{(.*?)\n\}',
            variables,
            re.S,
        )
        self.assertIsNotNone(variable)
        self.assertRegex(variable.group(1), r"\bdefault\s*=\s*null\b")
        self.assertIn("frontdoor_custom_domain_host_name", variable.group(1))
        self.assertIn("frontdoor_certificate_type", variable.group(1))
        self.assertIn("workload resource group", variable.group(1))
        self.assertIn("import it to", variable.group(1))
        self.assertIn("frontdoor_custom_domain_dns_txt_additional_values", variable.group(1))
        self.assertRegex(
            variable.group(1),
            r"(?s)validation\s*\{.*?Microsoft\\\\\.Network/dnszones",
        )
        self.assertRegex(
            variable.group(1),
            r"(?s)validation\s*\{.*?frontdoor_custom_domain_host_name.*?!=\s*\"\"",
        )
        self.assertRegex(
            variable.group(1),
            r"(?s)validation\s*\{.*?frontdoor_certificate_type\s*==\s*\"ManagedCertificate\"",
        )
        self.assertIn("frontdoor_custom_domain_dns_txt_ttl to its current TTL", variable.group(1))
        ttl_variable = re.search(
            r'variable\s+"frontdoor_custom_domain_dns_txt_ttl"\s*\{(.*?)\n\}',
            variables,
            re.S,
        )
        self.assertIsNotNone(ttl_variable)
        self.assertRegex(ttl_variable.group(1), r"\bdefault\s*=\s*3600\b")
        self.assertRegex(
            ttl_variable.group(1),
            r"(?s)validation\s*\{.*?frontdoor_custom_domain_dns_txt_ttl\s*>\s*0"
            r".*?floor\(var\.frontdoor_custom_domain_dns_txt_ttl\)",
        )
        self.assertIn("azurerm_dns_txt_record", main)
        self.assertRegex(
            main,
            r'data\s+"azurerm_client_config"\s+"dns_validation"\s*\{\s*'
            r'count\s*=\s*local\.use_custom_domain_dns_zone',
        )
        self.assertRegex(
            main,
            r'resource\s+"azurerm_dns_txt_record"\s+"frontdoor_validation"\s*\{'
            r'\s*count\s*=\s*local\.use_custom_domain_dns_zone',
        )
        self.assertRegex(
            main,
            r'use_custom_domain_dns_zone\s*=\s*local\.use_custom_domain\s*&&\s*'
            r'var\.frontdoor_custom_domain_dns_zone_id\s*!=\s*null',
        )
        self.assertRegex(
            main,
            r'dns_zone_id\s*=\s*local\.use_custom_domain_dns_zone\s*\?\s*'
            r'var\.frontdoor_custom_domain_dns_zone_id\s*:\s*null',
        )
        self.assertRegex(
            main,
            r'custom_domain_in_dns_zone\s*=\s*local\.use_custom_domain_dns_zone\s*&&\s*'
            r'\(local\.custom_domain_host\s*==\s*local\.dns_zone_name\s*\|\|\s*'
            r'endswith\(local\.custom_domain_host,\s*"\.\$\{local\.dns_zone_name\}"\)\)',
        )

    def test_frontdoor_dns_zone_writes_only_the_zone_relative_validation_txt(self):
        main = read(SECURITY_MAIN)
        validation = re.search(
            r'resource\s+"azurerm_dns_txt_record"\s+"frontdoor_validation"\s*\{(.*?)\n\}',
            main,
            re.S,
        )
        self.assertIsNotNone(validation)
        body = validation.group(1)
        self.assertRegex(body, r"\bname\s*=\s*local\.dns_validation_record_name")
        self.assertRegex(body, r"\bzone_name\s*=\s*local\.dns_zone_name")
        self.assertRegex(body, r"\bttl\s*=\s*var\.frontdoor_custom_domain_dns_txt_ttl")
        self.assertRegex(
            body,
            r"(?s)record\s*\{\s*value\s*=\s*"
            r"azurerm_cdn_frontdoor_custom_domain\.platform\[0\]\.validation_token\s*\}"
            r".*?dynamic\s+\"record\"\s*\{\s*for_each\s*=\s*"
            r"var\.frontdoor_custom_domain_dns_txt_additional_values",
        )
        self.assertEqual(len(re.findall(r"\bprecondition\s*\{", body)), 3)
        self.assertRegex(
            body,
            r"(?s)condition\s*=\s*local\.custom_domain_in_dns_zone.*?"
            r"condition\s*=\s*lower\(local\.dns_zone_resource_group\)\s*==\s*"
            r"lower\(var\.resource_group_name\).*?"
            r"condition\s*=\s*local\.dns_zone_subscription_id\s*==\s*"
            r"lower\(data\.azurerm_client_config\.dns_validation\[0\]\.subscription_id\)",
        )
        self.assertRegex(main, r'dns_validation_record_name\s*=\s*.*"_dnsauth')
        # Traffic routing stays with the customer; this feature must not add
        # or replace a CNAME/A record in the customer's zone.
        self.assertNotRegex(
            main,
            r'resource\s+"azurerm_dns_(?:cname|a|aaaa)_record"\s+"frontdoor',
        )


# -- Negative self-tests: each one is a defect this guard must catch ----------
class GuardCatchesTheDefectTests(unittest.TestCase):
    def test_the_real_tree_is_clean(self):
        for path in terraform_files() + workflow_files():
            text = read(path)
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(audit_type_literals(text), [])
                self.assertEqual(audit_near_misses(text), [])

    def test_catches_the_defect_this_guard_was_written_for(self):
        # The exact pair the module carried: both strings are published, and
        # together they can no longer create a policy.
        findings = audit_rule_set_pair(
            "DefaultRuleSet", "1.0", datetime.date(2026, 12, 12)
        )
        self.assertTrue(findings)
        self.assertIn("can no longer be used to create a WAF policy", findings[0])
        self.assertIn("2026-06-01", findings[0])

    def test_the_same_pair_was_acceptable_before_its_creation_date(self):
        # The guard is a function of the date, not of an opinion. Before
        # 1 June 2026 that pair was fine, and saying otherwise would have been
        # a finding nobody could act on at the time.
        self.assertEqual(
            audit_rule_set_pair("DefaultRuleSet", "1.0", datetime.date(2026, 5, 31)),
            [],
        )

    def test_catches_a_type_and_version_that_do_not_go_together(self):
        # The realistic half-migration: the version is moved to 2.1 and the
        # type is left behind. Both strings are published; the pair is not.
        findings = audit_rule_set_pair(
            "DefaultRuleSet", "2.1", datetime.date(2026, 12, 12)
        )
        self.assertTrue(findings)
        self.assertIn("not a pair", findings[0])

    def test_catches_a_version_that_does_not_exist(self):
        self.assertTrue(
            audit_rule_set_pair(
                "Microsoft_DefaultRuleSet", "2.3", datetime.date(2026, 12, 12)
            )
        )

    def test_catches_the_capitalisation_trap(self):
        # The single most likely way the type goes wrong: "Ruleset" reads as
        # correct to a human and does not exist at Microsoft. It does not
        # match the published shape at all, so only the near-miss sweep sees
        # it -- which is why that sweep exists.
        text = '  type = "Microsoft_DefaultRuleset"\n'
        self.assertEqual(audit_type_literals(text), [])
        findings = audit_near_misses(text)
        self.assertTrue(findings)
        self.assertIn("Microsoft_DefaultRuleSet", findings[0])

    def test_catches_a_separator_and_a_lower_cased_type(self):
        for token in (
            "Microsoft-DefaultRuleSet",
            "microsoft_defaultruleset",
            "DEFAULTRULESET",
            "Microsoft_Bot-Manager-Rule-Set",
        ):
            with self.subTest(token=token):
                self.assertTrue(audit_near_misses(f'  type = "{token}"\n'), token)

    def test_catches_a_plausible_type_that_does_not_exist(self):
        # Reads perfectly. Is not published.
        findings = audit_type_literals('  type = "Microsoft_OwaspRuleSet"\n')
        self.assertTrue(findings)
        self.assertIn("not one this repository has verified", findings[0])

    def test_catches_a_type_under_an_unrelated_local(self):
        self.assertTrue(
            audit_type_literals('locals {\n  extra_waf = "Microsoft_CveRuleSet"\n}\n')
        )

    def test_catches_a_type_in_every_other_place_it_could_hide(self):
        for text in (
            'variable "waf_set" {\n  default = "Microsoft_FooRuleSet"\n}\n',
            '  sets = { drs = "Microsoft_FooRuleSet" }\n',
            'module "security" {\n  waf_set = "Microsoft_FooRuleSet"\n}\n',
            'waf_set = "Microsoft_FooRuleSet"\n',
            '{"waf_set": "Microsoft_FooRuleSet"}\n',
            '  name = format("%s", "Microsoft_FooRuleSet")\n',
            '  name = "${""}Microsoft_FooRuleSet"\n',
        ):
            with self.subTest(form=text.strip()):
                self.assertTrue(audit_type_literals(text))

    def test_a_verified_type_anywhere_is_not_a_finding(self):
        for rule_set_type in KNOWN_TYPES:
            with self.subTest(type=rule_set_type):
                self.assertEqual(audit_type_literals(f'  x = "{rule_set_type}"\n'), [])
                self.assertEqual(audit_near_misses(f'  x = "{rule_set_type}"\n'), [])

    def test_prose_and_terraform_identifiers_are_not_findings(self):
        # A sweep that fires on ordinary writing or on the provider's own
        # identifiers gets switched off, so prove it does not.
        for line in (
            "# The Default Rule Set (DRS) protects the sign-in path.",
            "  managed_rule {",
            "    ruleSetVersion: '2.2'",
            'resource "azurerm_cdn_frontdoor_rule_set" "platform" {',
            "# Get-AzFrontDoorWafManagedRuleSetDefinition lists them service-side.",
            "# a managed rule set, by any other name",
            "  cdn_frontdoor_rule_set_ids = [azurerm_cdn_frontdoor_rule_set.a.id]",
        ):
            with self.subTest(line=line):
                self.assertEqual(audit_type_literals(line), [], "false positive")
                self.assertEqual(audit_near_misses(line), [], "false positive")

    def test_an_exclusion_block_before_the_type_no_longer_hides_it(self):
        # A non-greedy body regex would stop at the first closing brace, so an
        # exclusion placed first would truncate the block and the type would
        # never be examined. This module has seven exclusions.
        text = (
            "  managed_rule {\n"
            "    exclusion {\n"
            '      match_variable = "QueryStringArgNames"\n'
            '      selector       = "code"\n'
            "    }\n"
            '    type    = "DefaultRuleSet"\n'
            '    version = "1.0"\n'
            "  }\n"
        )
        self.assertEqual(managed_rule_pairs(text), [("DefaultRuleSet", "1.0")])

    def test_an_exclusion_attribute_is_not_read_as_the_rule_sets_own(self):
        text = (
            "  managed_rule {\n"
            '    type    = "Microsoft_DefaultRuleSet"\n'
            '    version = "2.2"\n'
            "    exclusion {\n"
            '      type    = "not-an-attribute-of-the-rule-set"\n'
            '      version = "9.9"\n'
            "    }\n"
            "  }\n"
        )
        self.assertEqual(
            managed_rule_pairs(text), [("Microsoft_DefaultRuleSet", "2.2")]
        )

    def test_an_expression_half_is_not_judged_as_a_literal(self):
        text = (
            "  managed_rule {\n"
            "    type    = local.frontdoor_default_rule_set.type\n"
            "    version = local.frontdoor_default_rule_set.version\n"
            "  }\n"
        )
        self.assertEqual(managed_rule_pairs(text), [(None, None)])

    def test_the_locals_audit_catches_a_value_with_no_citation(self):
        text = (
            "locals {\n"
            "  frontdoor_default_rule_set = {\n"
            f'    type = "{EXPECTED_TYPE}"\n'
            f'    version = "{EXPECTED_VERSION}"\n'
            "  }\n"
            "}\n"
        )
        findings = audit_locals_citations(text)
        self.assertEqual(len(findings), 2, findings)
        self.assertTrue(all("no comment above it" in f for f in findings), findings)

    def test_the_locals_audit_catches_a_citation_whose_url_is_missing(self):
        text = (
            "locals {\n"
            "  # DRS upgrade page\n"
            f'    type = "{EXPECTED_TYPE}"\n'
            "  # support policy page\n"
            f'    version = "{EXPECTED_VERSION}"\n'
            "}\n"
        )
        findings = audit_locals_citations(text)
        self.assertTrue(
            any("does not appear in the file" in f for f in findings), findings
        )

    def test_the_locals_audit_catches_a_comment_naming_the_wrong_page(self):
        text = (
            "locals {\n"
            f"  # {UPGRADE_DOC}\n"
            f"  # {SUPPORT_DOC}\n"
            "  # support policy page\n"
            f'    type = "{EXPECTED_TYPE}"\n'
            "  # support policy page\n"
            f'    version = "{EXPECTED_VERSION}"\n'
            "}\n"
        )
        findings = audit_locals_citations(text)
        self.assertTrue(findings)
        self.assertTrue(any("DRS upgrade page" in f for f in findings), findings)

    def test_the_locals_audit_catches_a_silently_changed_pair(self):
        text = (
            "locals {\n"
            f"  # {UPGRADE_DOC}\n"
            f"  # {SUPPORT_DOC}\n"
            "  # DRS upgrade page\n"
            '    type = "Microsoft_DefaultRuleSet"\n'
            "  # support policy page\n"
            '    version = "2.0"\n'
            "}\n"
        )
        findings = audit_locals_citations(text)
        self.assertTrue(any("security change" in f for f in findings), findings)

    def test_the_locals_audit_passes_on_the_real_file(self):
        self.assertEqual(
            audit_locals_citations(read(SECURITY_LOCALS)), []
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
