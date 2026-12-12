"""Offline guard: Front Door must strip viewer-supplied client-IP headers.

AZURE ARCH-17 (board issue #60). The core's break-glass admin rate limiter
keys its bucket on `X-Azure-SocketIP` when CNA_APPLIANCE_CLOUD is `azure`
(the core's apps/cna-web/lib/trusted-client-ip.ts, TRUSTED_EDGE_BY_CLOUD).
Front Door strips only `X-FD-*` from a viewer request, so without a rule set
a viewer can contribute to that header and manufacture a fresh rate-limit
bucket per request. The fix is a rules-engine rule that deletes
`X-Azure-SocketIP` and `X-Azure-ClientIP` from every inbound request, bound to
every route.

What this guard asserts, over the whole Terraform tree:

1. Some `azurerm_cdn_frontdoor_rule` deletes BOTH `X-Azure-SocketIP` and
   `X-Azure-ClientIP` with `header_action = "Delete"`. Header names are
   compared case-insensitively, because HTTP header names are.
2. No header action anywhere Appends or Overwrites either header. Overwrite
   with `{socket_ip}` looks like a fix and is not one: if Front Door appends
   its own value after the rule set runs, the origin sees "<ip>, <ip>" and the
   core's single-value check rejects every legitimate request. Delete is the
   only action that is safe whichever way round Azure orders the two.
3. The rule carrying those deletes is not `behavior_on_match = "Stop"`, and no
   rule in the same rule set with an equal or lower `order` is, so nothing can
   skip it.
4. EVERY `azurerm_cdn_frontdoor_route` in the tree binds a non-empty
   `cdn_frontdoor_rule_set_ids`, and the set it binds includes the rule set
   that holds the strip rule. A rule set no route references does nothing.
5. The evidence stays with the code: the module that declares the rule cites
   the Microsoft Learn pages the decision rests on, with the date they were
   read.

It is deliberately whitespace- and layout-insensitive: a brace-matching lexer
that ignores comments, quoted strings and heredocs finds the blocks, so
alignment, attribute order, one-line blocks and a `{` inside a comment or a
string all behave the same.

Scope note: this guard reads the Terraform tree only. Whether Azure runs a
rule set before or after it appends its own `X-Azure-SocketIP` is NOT
established by anything here — nothing in this repository has ever been
deployed. See the comment block above the resource in
infra/terraform/modules/security/main.tf.

No Terraform, no cloud, Python standard library only: it reads the tree as
text.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
SECURITY_MODULE = TERRAFORM_DIR / "modules" / "security" / "main.tf"

#: The headers a viewer must never be able to contribute to. Lower-cased
#: because HTTP header names are case-insensitive and a rule written
#: `x-azure-socketip` is the same rule.
VIEWER_FORGEABLE_HEADERS = ("x-azure-socketip", "x-azure-clientip")

#: The only header action that is safe on them. See the module comment.
SAFE_HEADER_ACTION = "delete"

#: Documentation this decision rests on. Each must be cited in the module that
#: declares the rule, so the evidence cannot drift away from the code.
REQUIRED_CITATIONS = (
    "learn.microsoft.com/azure/frontdoor/front-door-http-headers-protocol",
    "learn.microsoft.com/azure/frontdoor/front-door-rules-engine-actions",
)
#: Any ISO date, not a pinned one: re-reading a page and writing the new date
#: must not break the build, but dropping the date must. The date has to sit
#: near its citation, or it says nothing about that citation.
ISO_DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
CITATION_PROXIMITY_LINES = 6


# ── Lexing ────────────────────────────────────────────────────────────────────
def code_mask(text):
    """True for every character that is HCL code, False inside a comment, a
    quoted string or a heredoc. Brace matching uses this, so a `{` in a
    comment, a string or an interpolation never opens a block."""
    mask = [True] * len(text)
    n = len(text)
    i = 0
    while i < n:
        c = text[i]
        if c == "#" or (c == "/" and text.startswith("//", i)):
            j = text.find("\n", i)
            j = n if j < 0 else j
        elif c == "/" and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
        elif c == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                if text[j] == "\n":
                    break
                j += 1
            else:
                j = n
        elif c == "<" and text.startswith("<<", i):
            marker = re.match(r"<<-?([A-Za-z_][A-Za-z0-9_]*)", text[i:])
            if not marker:
                i += 1
                continue
            end = re.search(
                r"^\s*" + re.escape(marker.group(1)) + r"\s*$",
                text[i:],
                re.MULTILINE,
            )
            j = n if end is None else i + end.end()
        else:
            i += 1
            continue
        for k in range(i, min(j, n)):
            mask[k] = False
        i = max(j, i + 1)
    return mask


def iter_blocks(text):
    """Yield (header, body) for every `header { body }` at every depth.

    `header` is the text between the previous block boundary and the `{`,
    whitespace-collapsed, so `resource "a" "b" {` and a version split across
    three lines produce the same header string.
    """
    mask = code_mask(text)
    n = len(text)
    for i, c in enumerate(text):
        if c != "{" or not mask[i]:
            continue
        start = 0
        for k in range(i - 1, -1, -1):
            if mask[k] and text[k] in "\n{}":
                start = k + 1
                break
        header = " ".join(text[start:i].split())
        depth = 0
        close = None
        for j in range(i, n):
            if not mask[j]:
                continue
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    close = j
                    break
        if close is None:
            continue
        yield header, text[i + 1 : close]


RESOURCE_HEADER = re.compile(r'^resource\s+"([^"]+)"\s+"([^"]+)"$')


def iter_resources(sources):
    """Yield (path, type, name, body) for every resource in `sources`.

    `sources` is a mapping of label -> HCL text, so the repository tests and
    the synthetic negative tests below share one code path.
    """
    for path, text in sources.items():
        for header, body in iter_blocks(text):
            match = RESOURCE_HEADER.match(header)
            if match:
                yield path, match.group(1), match.group(2), body


def attr(body, name):
    """The raw right-hand side of `name = ...`, or None.

    `\\b` before the name means `header_name = ...` is never read as `name`:
    there is no word boundary between `_` and `n`.
    """
    mask = code_mask(body)
    for match in re.finditer(r"\b" + re.escape(name) + r"\s*=\s*", body):
        if not mask[match.start()]:
            continue
        rest = body[match.end() :]
        line = rest.split("\n", 1)[0].strip()
        if line.startswith("["):
            closing = rest.find("]")
            if closing >= 0:
                return " ".join(rest[: closing + 1].split())
        return line
    return None


def string_attr(body, name):
    """`name = "value"` as the unquoted value, lower-cased, or None."""
    raw = attr(body, name)
    if raw is None:
        return None
    match = re.match(r'^"([^"]*)"', raw)
    return match.group(1).lower() if match else None


def header_actions(sources):
    """Every request/response header action, as dicts.

    Each carries its resource, the action verb and the header name, both
    lower-cased, plus the enclosing rule's order and behavior_on_match.
    """
    found = []
    for path, rtype, rname, body in iter_resources(sources):
        if rtype != "azurerm_cdn_frontdoor_rule":
            continue
        order = attr(body, "order")
        behavior = string_attr(body, "behavior_on_match")
        for header, inner in iter_blocks(body):
            if header not in ("request_header_action", "response_header_action"):
                continue
            found.append(
                {
                    "path": path,
                    "resource": rname,
                    "rule_set": attr(body, "cdn_frontdoor_rule_set_id"),
                    "block": header,
                    "action": (string_attr(inner, "header_action") or ""),
                    "header": (string_attr(inner, "header_name") or ""),
                    "order": order,
                    "behavior_on_match": behavior,
                    "body": body,
                }
            )
    return found


def strip_findings(sources):
    """Everything wrong with the viewer-header strip, as readable strings.

    Empty means the tree is in the state ARCH-17 requires.
    """
    findings = []
    actions = header_actions(sources)

    deletes = {}
    for act in actions:
        if act["header"] not in VIEWER_FORGEABLE_HEADERS:
            continue
        if act["block"] != "request_header_action":
            findings.append(
                f"{act['path']}: {act['resource']} acts on {act['header']} in a "
                f"{act['block']}; only the request side matters here."
            )
            continue
        if act["action"] != SAFE_HEADER_ACTION:
            findings.append(
                f"{act['path']}: {act['resource']} uses header_action "
                f"'{act['action']}' on {act['header']}. Only 'Delete' is safe: "
                "Append and Overwrite can leave a viewer-influenced or "
                "comma-merged value at the origin."
            )
            continue
        deletes.setdefault(act["header"], []).append(act)

    for wanted in VIEWER_FORGEABLE_HEADERS:
        if wanted not in deletes:
            findings.append(
                f"no azurerm_cdn_frontdoor_rule deletes {wanted} from inbound "
                "requests; a viewer can supply it and the core's break-glass "
                "rate limiter buckets whoever the caller claims to be."
            )

    # The rule sets that actually carry a strip, and the strip rules' orders.
    stripping_rule_sets = set()
    strip_orders = {}
    for header, acts in deletes.items():
        for act in acts:
            if act["behavior_on_match"] == "stop":
                findings.append(
                    f"{act['path']}: {act['resource']} deletes {header} but is "
                    "behavior_on_match = \"Stop\"; a later rule would never run."
                )
            if act["rule_set"]:
                stripping_rule_sets.add(act["rule_set"])
            else:
                # Without this the route-binding check below would simply
                # have nothing to look for, and the guard would pass.
                findings.append(
                    f"{act['path']}: {act['resource']} deletes {header} but "
                    "declares no cdn_frontdoor_rule_set_id, so no route can "
                    "bind it."
                )
            if not _depends_on_origin(act["body"]):
                findings.append(
                    f"{act['path']}: {act['resource']} deletes {header} but has "
                    "no depends_on referencing azurerm_cdn_frontdoor_origin_group "
                    "and azurerm_cdn_frontdoor_origin. The azurerm docs for "
                    "azurerm_cdn_frontdoor_rule require it: without it Terraform "
                    "may create the rule before the origin exists, and the first "
                    "apply of a never-deployed environment is where that lands."
                )
            if act["order"] is not None:
                strip_orders.setdefault(act["rule_set"], []).append(act["order"])

    # Nothing in the same rule set may stop evaluation before the strip runs.
    for path, rtype, rname, body in iter_resources(sources):
        if rtype != "azurerm_cdn_frontdoor_rule":
            continue
        rule_set = attr(body, "cdn_frontdoor_rule_set_id")
        if rule_set not in strip_orders:
            continue
        if string_attr(body, "behavior_on_match") != "stop":
            continue
        order = attr(body, "order")
        if order is None:
            continue
        for strip_order in strip_orders[rule_set]:
            if _numeric(order) is not None and _numeric(strip_order) is not None:
                if _numeric(order) <= _numeric(strip_order):
                    findings.append(
                        f"{path}: {rname} has order {order} and "
                        'behavior_on_match = "Stop", at or before the strip '
                        f"rule's order {strip_order}; it can skip the strip."
                    )

    findings.extend(_route_findings(sources, stripping_rule_sets))
    return findings


def _numeric(raw):
    try:
        return float(str(raw).strip())
    except (TypeError, ValueError):
        return None


def _route_findings(sources, stripping_rule_sets):
    """A rule set no route references does nothing."""
    findings = []
    routes = 0
    for path, rtype, rname, body in iter_resources(sources):
        if rtype != "azurerm_cdn_frontdoor_route":
            continue
        routes += 1
        bound = attr(body, "cdn_frontdoor_rule_set_ids")
        if bound is None:
            findings.append(
                f"{path}: route {rname} declares no cdn_frontdoor_rule_set_ids, "
                "so the header-strip rule set never runs for it."
            )
            continue
        if re.fullmatch(r"\[\s*\]", bound.strip()):
            findings.append(
                f"{path}: route {rname} binds an empty cdn_frontdoor_rule_set_ids."
            )
            continue
        if stripping_rule_sets and not any(
            _binds(bound, _rule_set_token(ref)) for ref in stripping_rule_sets
        ):
            findings.append(
                f"{path}: route {rname} binds {bound}, which does not include "
                "the rule set that carries the header strip."
            )
    if routes == 0:
        findings.append(
            "no azurerm_cdn_frontdoor_route found at all; this guard would "
            "pass vacuously, so it fails instead."
        )
    return findings


def _rule_set_token(reference):
    """`azurerm_cdn_frontdoor_rule_set.platform.id` -> the resource address.

    Matching on the address rather than the whole expression means a route
    that wraps the reference in a list, a conditional or a `concat` still
    counts as binding it.
    """
    match = re.search(r"azurerm_cdn_frontdoor_rule_set\.[A-Za-z0-9_\-]+", reference or "")
    return match.group(0) if match else None


def _depends_on_origin(body):
    """True when the rule's `depends_on` names the origin group and origin.

    azurerm's docs for `azurerm_cdn_frontdoor_rule` state the resource "must
    include a `depends_on` meta-argument which references the
    `azurerm_cdn_frontdoor_origin` and the `azurerm_cdn_frontdoor_origin_group`"
    (provider docs at v4.81.0, read 2026-12-12). The rule's only implicit
    edge runs through the rule set to the profile, so nothing else supplies
    the ordering.
    """
    raw = attr(body, "depends_on")
    if raw is None:
        # `attr` stops at a line break for a non-`[` value; a multi-line list
        # starts with `[`, which it handles, but be defensive and fall back to
        # the whole body when the attribute is spread oddly.
        return False
    if not raw.strip().startswith("["):
        mask = code_mask(body)
        match = re.search(r"\bdepends_on\s*=\s*\[", body)
        if match is None or not mask[match.start()]:
            return False
        depth = 0
        for index in range(match.end() - 1, len(body)):
            if body[index] == "[":
                depth += 1
            elif body[index] == "]":
                depth -= 1
                if depth == 0:
                    raw = body[match.end() - 1 : index + 1]
                    break
    return (
        "azurerm_cdn_frontdoor_origin_group." in raw
        and re.search(r"azurerm_cdn_frontdoor_origin\.", raw) is not None
    )


def _binds(bound, token):
    """True when `bound` references exactly `token`, not a longer name.

    A plain substring test would accept a route bound to
    `azurerm_cdn_frontdoor_rule_set.platform_extra.id` as binding
    `...rule_set.platform`, because the one is a prefix of the other -- the
    guard's headline assertion would then be defeated by a resource name.
    """
    if not token:
        return False
    return re.search(re.escape(token) + r"(?![A-Za-z0-9_\-])", bound) is not None


def citation_dates(text):
    """For each required citation, the read date near it, or None.

    "Near" is `CITATION_PROXIMITY_LINES` either side. A URL that is absent
    altogether also maps to None, so one check covers both "the citation is
    gone" and "the citation lost its date".
    """
    lines = text.splitlines()
    result = {}
    for url in REQUIRED_CITATIONS:
        found = None
        for index, line in enumerate(lines):
            if url not in line:
                continue
            low = max(0, index - CITATION_PROXIMITY_LINES)
            high = min(len(lines), index + CITATION_PROXIMITY_LINES + 1)
            match = ISO_DATE.search("\n".join(lines[low:high]))
            if match:
                found = match.group(0)
                break
        result[url] = found
    return result


def tree_sources():
    return {
        str(path.relative_to(ROOT)).replace("\\", "/"): path.read_text(encoding="utf-8")
        for path in sorted(TERRAFORM_DIR.rglob("*.tf"))
    }


# ── The repository as it stands ───────────────────────────────────────────────
class RepositoryTests(unittest.TestCase):
    def test_viewer_supplied_client_ip_headers_are_stripped_at_the_edge(self):
        findings = strip_findings(tree_sources())
        self.assertEqual([], findings, "\n".join(["AZURE ARCH-17:", *findings]))

    def test_the_tree_really_contains_a_front_door_rule_to_check(self):
        """Without this, every assertion above could pass on an empty tree."""
        rules = [
            name
            for _, rtype, name, _ in iter_resources(tree_sources())
            if rtype == "azurerm_cdn_frontdoor_rule"
        ]
        self.assertTrue(rules, "no azurerm_cdn_frontdoor_rule in the tree")

    def test_the_evidence_is_cited_next_to_the_code(self):
        # assertTrue, not assertIn: assertIn would print the whole module as
        # the container and bury the message under a few hundred lines.
        text = SECURITY_MODULE.read_text(encoding="utf-8")
        for url, dated in citation_dates(text).items():
            self.assertTrue(
                dated is not None,
                f"{SECURITY_MODULE.name} cites {url} but no longer records a "
                f"read date within {CITATION_PROXIMITY_LINES} lines of it. A "
                "citation whose date has drifted away from it is evidence "
                "nobody can age.",
            )


# ── The guard catches what it is for ─────────────────────────────────────────
ROUTE = """
resource "azurerm_cdn_frontdoor_route" "web" {
  name                       = "r"
  cdn_frontdoor_rule_set_ids = [azurerm_cdn_frontdoor_rule_set.platform.id]
}
"""

GOOD_RULE = """
resource "azurerm_cdn_frontdoor_rule_set" "platform" {
  name = "rules"
}

resource "azurerm_cdn_frontdoor_rule" "strip" {
  name                      = "strip"
  cdn_frontdoor_rule_set_id = azurerm_cdn_frontdoor_rule_set.platform.id
  order                     = 1
  behavior_on_match         = "Continue"

  depends_on = [
    azurerm_cdn_frontdoor_origin_group.web,
    azurerm_cdn_frontdoor_origin.web,
  ]

  actions {
    request_header_action {
      header_action = "Delete"
      header_name   = "X-Azure-SocketIP"
    }
    request_header_action {
      header_action = "Delete"
      header_name   = "X-Azure-ClientIP"
    }
  }
}
"""


class GuardCatchesRegressionTests(unittest.TestCase):
    def assertFinding(self, sources, needle):
        findings = strip_findings(sources)
        self.assertTrue(
            any(needle in f for f in findings),
            f"expected a finding containing {needle!r}; got {findings!r}",
        )

    def test_the_good_shape_is_accepted(self):
        self.assertEqual([], strip_findings({"ok.tf": GOOD_RULE + ROUTE}))

    def test_catches_the_original_state_with_no_rule_at_all(self):
        self.assertFinding({"a.tf": ROUTE}, "no azurerm_cdn_frontdoor_rule deletes")

    def test_catches_a_missing_socketip_delete(self):
        body = GOOD_RULE.replace('header_name   = "X-Azure-SocketIP"', 'header_name   = "X-Something-Else"')
        self.assertFinding({"a.tf": body + ROUTE}, "deletes x-azure-socketip")

    def test_catches_a_missing_clientip_delete(self):
        body = GOOD_RULE.replace('header_name   = "X-Azure-ClientIP"', 'header_name   = "X-Other"')
        self.assertFinding({"a.tf": body + ROUTE}, "deletes x-azure-clientip")

    def test_catches_overwrite_instead_of_delete(self):
        body = GOOD_RULE.replace(
            '      header_action = "Delete"\n      header_name   = "X-Azure-SocketIP"',
            '      header_action = "Overwrite"\n      header_name   = "X-Azure-SocketIP"\n'
            '      value         = "{socket_ip}"',
        )
        self.assertFinding({"a.tf": body + ROUTE}, "header_action 'overwrite'")

    def test_catches_append(self):
        body = GOOD_RULE.replace('header_action = "Delete"', 'header_action = "Append"', 1)
        self.assertFinding({"a.tf": body + ROUTE}, "header_action 'append'")

    def test_a_response_header_action_does_not_satisfy_the_request_side(self):
        body = GOOD_RULE.replace("request_header_action {", "response_header_action {", 1)
        self.assertFinding({"a.tf": body + ROUTE}, "only the request side matters")

    def test_catches_a_route_that_binds_no_rule_set(self):
        route = ROUTE.replace(
            "  cdn_frontdoor_rule_set_ids = [azurerm_cdn_frontdoor_rule_set.platform.id]\n", ""
        )
        self.assertFinding({"a.tf": GOOD_RULE + route}, "declares no cdn_frontdoor_rule_set_ids")

    def test_catches_a_route_that_binds_an_empty_list(self):
        route = ROUTE.replace(
            "[azurerm_cdn_frontdoor_rule_set.platform.id]", "[]"
        )
        self.assertFinding({"a.tf": GOOD_RULE + route}, "empty cdn_frontdoor_rule_set_ids")

    def test_catches_a_route_bound_to_a_different_rule_set(self):
        route = ROUTE.replace(
            "azurerm_cdn_frontdoor_rule_set.platform.id",
            "azurerm_cdn_frontdoor_rule_set.somethingelse.id",
        )
        self.assertFinding({"a.tf": GOOD_RULE + route}, "does not include")

    def test_a_route_binding_through_a_conditional_still_counts(self):
        route = ROUTE.replace(
            "[azurerm_cdn_frontdoor_rule_set.platform.id]",
            "concat([azurerm_cdn_frontdoor_rule_set.platform.id], var.extra_rule_sets)",
        )
        self.assertEqual([], strip_findings({"a.tf": GOOD_RULE + route}))

    def test_catches_a_strip_rule_that_stops_evaluation(self):
        body = GOOD_RULE.replace('behavior_on_match         = "Continue"', 'behavior_on_match         = "Stop"')
        self.assertFinding({"a.tf": body + ROUTE}, 'behavior_on_match = "Stop"')

    def test_catches_an_earlier_rule_that_stops_evaluation(self):
        earlier = """
resource "azurerm_cdn_frontdoor_rule" "earlier" {
  name                      = "earlier"
  cdn_frontdoor_rule_set_id = azurerm_cdn_frontdoor_rule_set.platform.id
  order                     = 0
  behavior_on_match         = "Stop"
  actions {
    request_header_action {
      header_action = "Delete"
      header_name   = "X-Unrelated"
    }
  }
}
"""
        self.assertFinding({"a.tf": GOOD_RULE + earlier + ROUTE}, "it can skip the strip")

    def test_a_later_stopping_rule_is_not_a_finding(self):
        later = """
resource "azurerm_cdn_frontdoor_rule" "later" {
  name                      = "later"
  cdn_frontdoor_rule_set_id = azurerm_cdn_frontdoor_rule_set.platform.id
  order                     = 9
  behavior_on_match         = "Stop"
  actions {
    request_header_action {
      header_action = "Delete"
      header_name   = "X-Unrelated"
    }
  }
}
"""
        self.assertEqual([], strip_findings({"a.tf": GOOD_RULE + later + ROUTE}))

    def test_a_lower_cased_header_name_is_the_same_header(self):
        body = GOOD_RULE.replace('"X-Azure-SocketIP"', '"x-azure-socketip"')
        self.assertEqual([], strip_findings({"a.tf": body + ROUTE}))

    def test_a_lower_cased_action_verb_is_accepted(self):
        body = GOOD_RULE.replace('header_action = "Delete"', 'header_action = "delete"')
        self.assertEqual([], strip_findings({"a.tf": body + ROUTE}))

    def test_alignment_does_not_hide_the_action(self):
        body = GOOD_RULE.replace("header_action = ", "header_action      =    ")
        self.assertEqual([], strip_findings({"a.tf": body + ROUTE}))

    def test_a_commented_out_delete_does_not_satisfy_the_guard(self):
        body = GOOD_RULE.replace(
            '    request_header_action {\n      header_action = "Delete"\n'
            '      header_name   = "X-Azure-ClientIP"\n    }',
            '    # request_header_action {\n    #   header_action = "Delete"\n'
            '    #   header_name   = "X-Azure-ClientIP"\n    # }',
        )
        self.assertFinding({"a.tf": body + ROUTE}, "deletes x-azure-clientip")

    def test_a_brace_inside_a_string_does_not_break_block_matching(self):
        body = GOOD_RULE.replace(
            'behavior_on_match         = "Continue"',
            'behavior_on_match         = "Continue"\n  # a { brace } in a comment\n',
        )
        self.assertEqual([], strip_findings({"a.tf": body + ROUTE}))

    def test_a_tree_with_no_route_is_a_finding_not_a_vacuous_pass(self):
        self.assertFinding({"a.tf": GOOD_RULE}, "pass vacuously")

    def test_catches_a_missing_depends_on(self):
        body = GOOD_RULE.replace(
            "  depends_on = [\n"
            "    azurerm_cdn_frontdoor_origin_group.web,\n"
            "    azurerm_cdn_frontdoor_origin.web,\n"
            "  ]\n\n",
            "",
        )
        self.assertFinding({"a.tf": body + ROUTE}, "no depends_on referencing")

    def test_catches_a_depends_on_that_names_only_the_origin_group(self):
        body = GOOD_RULE.replace("    azurerm_cdn_frontdoor_origin.web,\n", "")
        self.assertFinding({"a.tf": body + ROUTE}, "no depends_on referencing")

    def test_catches_a_depends_on_that_names_only_the_origin(self):
        body = GOOD_RULE.replace("    azurerm_cdn_frontdoor_origin_group.web,\n", "")
        self.assertFinding({"a.tf": body + ROUTE}, "no depends_on referencing")

    def test_a_single_line_depends_on_is_accepted(self):
        body = GOOD_RULE.replace(
            "  depends_on = [\n"
            "    azurerm_cdn_frontdoor_origin_group.web,\n"
            "    azurerm_cdn_frontdoor_origin.web,\n"
            "  ]",
            "  depends_on = [azurerm_cdn_frontdoor_origin_group.web, "
            "azurerm_cdn_frontdoor_origin.web]",
        )
        self.assertEqual([], strip_findings({"a.tf": body + ROUTE}))

    def test_catches_a_strip_rule_with_no_rule_set(self):
        body = GOOD_RULE.replace(
            "  cdn_frontdoor_rule_set_id = azurerm_cdn_frontdoor_rule_set.platform.id\n",
            "",
        )
        self.assertFinding({"a.tf": body + ROUTE}, "declares no cdn_frontdoor_rule_set_id")

    def test_a_route_bound_to_a_name_that_merely_starts_the_same_is_a_finding(self):
        """`...rule_set.platform` is a prefix of `...rule_set.platform_extra`."""
        route = ROUTE.replace(
            "azurerm_cdn_frontdoor_rule_set.platform.id",
            "azurerm_cdn_frontdoor_rule_set.platform_extra.id",
        )
        self.assertFinding({"a.tf": GOOD_RULE + route}, "does not include")


class CitationTests(unittest.TestCase):
    URL = REQUIRED_CITATIONS[0]

    def test_a_cited_url_with_a_nearby_date_is_accepted(self):
        text = f"# see {self.URL}\n# read 2026-12-12\n"
        self.assertEqual(self.URL, next(iter(citation_dates(text))))
        self.assertEqual("2026-12-12", citation_dates(text)[self.URL])

    def test_any_iso_date_is_accepted_not_a_pinned_one(self):
        text = f"# see {self.URL}, read 2027-04-01\n"
        self.assertEqual("2027-04-01", citation_dates(text)[self.URL])

    def test_a_citation_with_no_date_near_it_is_a_finding(self):
        text = f"# read 2026-12-12\n" + "\n" * 20 + f"# see {self.URL}\n"
        self.assertIsNone(citation_dates(text)[self.URL])

    def test_a_missing_citation_is_a_finding(self):
        self.assertIsNone(citation_dates("# nothing here\n")[self.URL])


if __name__ == "__main__":
    unittest.main(verbosity=2)
