"""Offline guard: an Azure Monitor alert that notifies nobody, and an alert or
action group that no root can create, must never come back.

Issue #80, mirroring the sibling appliance's AWS ARCH-08. The lexer, the
`local` / ternary resolution and the reachability evaluator are ported from
`scripts/ci/test_alarm_delivery.py` in the AWS appliance; the resource types,
the attribute names, the metric table and the pinned module arguments are the
Azure-specific parts.

The audit the issue asked for found no instance of the three AWS defect shapes
in this repository, for one reason: before the change this guard was written
for, the observability module declared no alert, no action group and no
dashboard at all. It shipped diagnostic settings and virtual-network flow logs,
which record, and nothing that tells a person. So the answer is "none, because
none were declared", and the work was to declare them in the shape the sibling
settled on. This guard is what keeps the three shapes from arriving later.

WHAT THIS GUARD ASSERTS, exactly:

1. DELIVERY. Every `azurerm_monitor_metric_alert` anywhere under
   `infra/terraform` has at least one `action` block, and every one of those
   blocks sets `action_group_id` to a direct reference to an
   `azurerm_monitor_action_group` resource. A missing `action` block, a missing
   or empty `action_group_id`, a `local` with an empty-list or null branch, and
   a `dynamic "action"` whose `for_each` can resolve to empty are all findings.
   An alert with no action changes state in Azure Monitor and reaches nobody,
   which reads as monitoring in review.
2. REACHABILITY. For each workload root, every `azurerm_monitor_action_group`
   and `azurerm_monitor_metric_alert` declared in `modules/observability` is
   created under that root's DEFAULTS — the module arguments the root actually
   passes, falling back to the module's own variable defaults, with each
   `count` / `for_each` gate evaluated.
3. WIRING. Both workload roots pass every pinned argument to the observability
   module, and each alert target comes from another module's output rather than
   a literal.
4. RECEIVER. The module declares exactly one action group, its `email_receiver`
   is fed by a module variable and never by a literal address, and that
   variable is declared with an empty default in the module and in both
   workload roots. Empty is the deliberate choice recorded in the variable's
   description: the action group exists and every alert points at it even when
   no address is supplied, so an appliance deployed without one still applies.
5. METRICS. Every alert's `metric_namespace`, `metric_name`, `aggregation` and
   `operator` matches the pinned table below, which was read from the Microsoft
   metric references on 2026-12-12. `terraform validate` cannot check a metric
   name: a typo yields an alert that is created and never fires, which is the
   same defect as an alert that is never created, only harder to see.
6. DEPLOY-TIME WIRING. `CNA_ALARM_NOTIFICATION_EMAIL` is read into the step
   environment, resolved through `optional_var`, and passed as
   `-var="alarm_notification_email=..."` on EVERY workload plan path: both
   paths in `210-deploy.yml` and the one in each of `350-drift-dev.yml` and
   `360-drift-prod.yml`. Wiring deploy alone makes every drift run report the
   address as a change, which is the failure mode the issue called out.
   The check is anchored to the step: a workload plan step is one that runs
   `terraform plan` with a working directory ending in `/workload`, its own or
   its job's default, and each of the three lines must be inside THAT step.
   Counting the lines over the whole file, as the first version of this guard
   did, passes when they all sit in the platform step, and passes on a line
   that is commented out.

WHAT IT DOES NOT PROVE:

  * Nothing about a live subscription. No plan, no apply, no Azure call. It
    cannot show that an alert ever fired, that Azure accepted the action group,
    that the address exists or that anyone reads it.
  * Nothing about thresholds, windows or whether an alert is a good alert.
  * Nothing about whether a metric is emitted for the SKU in use. The table
    below pins the names against the documentation; only a live resource shows
    data.
  * It does not build Terraform's dependency graph, so it cannot show the
    absence of a cycle between modules.
  * It resolves a module argument of the form `module.<name>.<output>` as
    "present and not null". Every such assumption is listed by
    `unresolved_module_outputs()` and printed by the reachability test, so it
    is visible rather than silent.
  * It reads literal HCL as text. Any expression outside the small grammar
    below is reported as CANNOT RESOLVE OFFLINE and FAILS by that name. It is
    never treated as "fine" and never passes silently.

The grammar it evaluates: `true`, `false`, `null`, a quoted string, a number,
`var.NAME`, `local.NAME`, `module.NAME.OUTPUT`, `X == null`, `X != null`,
`X == ""`, `X != ""`, `!X`, `A && B`, `A || B`, parentheses, and the ternaries
`COND ? 1 : 0`, `COND ? [..] : []` and `COND ? local.NAME : {}`.

Python standard library only; no Terraform, no cloud, no init.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
OBSERVABILITY = TERRAFORM_DIR / "modules" / "observability"
WORKLOAD_ROOTS = (
    TERRAFORM_DIR / "environments" / "dev" / "workload",
    TERRAFORM_DIR / "environments" / "prod" / "workload",
)
WORKFLOWS = ROOT / ".github" / "workflows"

ALERT_TYPE = "azurerm_monitor_metric_alert"
ACTION_GROUP_TYPE = "azurerm_monitor_action_group"
GATED_TYPES = (ALERT_TYPE, ACTION_GROUP_TYPE)

# The arguments whose absence would silently un-create an alert. Pinned by name
# so that deleting one fails here instead of quietly reducing the alert set.
REQUIRED_MODULE_ARGUMENTS = (
    "enable_alerts",
    "alert_notification_email",
    "alert_target_postgres_server_id",
    "alert_target_frontdoor_profile_id",
    "alert_target_container_app_web_id",
    "alert_target_container_app_api_id",
)
# Arguments that must come from another module's output, never a literal.
MODULE_OUTPUT_ARGUMENTS = (
    "alert_target_postgres_server_id",
    "alert_target_frontdoor_profile_id",
    "alert_target_container_app_web_id",
    "alert_target_container_app_api_id",
)
EMAIL_VARIABLE = "alert_notification_email"
ROOT_EMAIL_VARIABLE = "alarm_notification_email"

# metric_namespace, metric_name, aggregation and operator per alert resource
# name. Read 2026-12-12 from:
#   https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-monitoring
#   https://learn.microsoft.com/azure/azure-monitor/reference/supported-metrics/microsoft-cdn-profiles-metrics
#   https://learn.microsoft.com/azure/azure-monitor/reference/supported-metrics/microsoft-app-containerapps-metrics
PINNED_METRICS = {
    "postgres_cpu": (
        "Microsoft.DBforPostgreSQL/flexibleServers",
        "cpu_percent",
        "Average",
        "GreaterThan",
    ),
    "postgres_storage": (
        "Microsoft.DBforPostgreSQL/flexibleServers",
        "storage_percent",
        "Average",
        "GreaterThan",
    ),
    "postgres_availability": (
        "Microsoft.DBforPostgreSQL/flexibleServers",
        "is_db_alive",
        "Maximum",
        "LessThan",
    ),
    "frontdoor_5xx": (
        "Microsoft.Cdn/profiles",
        "Percentage5XX",
        "Average",
        "GreaterThan",
    ),
    "frontdoor_origin_health": (
        "Microsoft.Cdn/profiles",
        "OriginHealthPercentage",
        "Average",
        "LessThan",
    ),
    # Maximum, not Total. Microsoft documents RestartCount as the cumulative
    # number of restarts of a replica since it was created, emitted once a
    # minute; Total sums that lifetime figure once per sample, so a single old
    # restart reads as one per minute of the window and the alert never
    # clears. Changing this back to Total is the defect this row pins.
    "container_app_web_restarts": (
        "Microsoft.App/containerapps",
        "RestartCount",
        "Maximum",
        "GreaterThan",
    ),
    "container_app_api_restarts": (
        "Microsoft.App/containerapps",
        "RestartCount",
        "Maximum",
        "GreaterThan",
    ),
}

# Every workflow file that plans the workload, and how many such plan paths it
# holds. 210 plans twice (the plan job and the apply job each build their own).
WORKLOAD_PLAN_PATHS = {
    "210-deploy.yml": 2,
    "350-drift-dev.yml": 1,
    "360-drift-prod.yml": 1,
}
DEPLOY_VARIABLE = "CNA_ALARM_NOTIFICATION_EMAIL"


# ─── Sentinels ───────────────────────────────────────────────────────────────


class _Sentinel:
    def __init__(self, label):
        self.label = label

    def __repr__(self):
        return self.label


NULL = _Sentinel("NULL")
# A value the guard knows is present and not null (a module output reading a
# resource attribute) but whose content it cannot know offline.
PRESENT = _Sentinel("PRESENT")
UNRESOLVED = _Sentinel("UNRESOLVED")


class CannotResolve(Exception):
    """Raised for any expression outside the documented grammar."""


# ─── Lexing: HCL as text, with comments, strings and heredocs masked out ─────


def code_mask(text):
    """True for every character that is HCL code, False inside a comment, a
    quoted string or a heredoc, so a brace in any of those never opens a block."""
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
        elif text.startswith("<<", i):
            opener = re.match(r"<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\n", text[i:])
            if not opener:
                i += 1
                continue
            closer = re.search(
                r"\n[ \t]*" + re.escape(opener.group(1)) + r"[ \t]*(\n|$)", text[i:]
            )
            j = i + (closer.end() if closer else n - i)
        else:
            i += 1
            continue
        for k in range(i, min(j, n)):
            mask[k] = False
        i = max(j, i + 1)
    return mask


def _matching_brace(text, mask, open_index, opener="{", closer="}"):
    depth = 0
    for i in range(open_index, len(text)):
        if not mask[i]:
            continue
        if text[i] == opener:
            depth += 1
        elif text[i] == closer:
            depth -= 1
            if depth == 0:
                return i
    return None


def blocks(text, header_pattern):
    """Yield (header match, body) for every block whose header matches,
    ignoring headers that appear inside a comment or a string."""
    mask = code_mask(text)
    for match in re.finditer(header_pattern, text):
        if not mask[match.start()]:
            continue
        open_index = text.find("{", match.end() - 1)
        if open_index < 0 or not mask[open_index]:
            continue
        close_index = _matching_brace(text, mask, open_index)
        if close_index is None:
            continue
        yield match, text[open_index + 1 : close_index]


RESOURCE_HEADER = r'resource\s+"(?P<type>[^"]+)"\s+"(?P<name>[^"]+)"\s*\{'
VARIABLE_HEADER = r'variable\s+"(?P<name>[^"]+)"\s*\{'
LOCALS_HEADER = r"(?m)^locals\s*\{"
MODULE_HEADER = r'module\s+"(?P<name>[^"]+)"\s*\{'
ACTION_HEADER = r"(?m)^[ \t]*action[ \t]*\{"
CRITERIA_HEADER = r"(?m)^[ \t]*criteria[ \t]*\{"
DYNAMIC_ACTION_HEADER = r'(?m)^[ \t]*dynamic[ \t]+"action"[ \t]*\{'
DYNAMIC_EMAIL_HEADER = r'(?m)^[ \t]*dynamic[ \t]+"email_receiver"[ \t]*\{'
EMAIL_RECEIVER_HEADER = r"(?m)^[ \t]*email_receiver[ \t]*\{"
CONTENT_HEADER = r"(?m)^[ \t]*content[ \t]*\{"


def _depths(body, mask):
    """Brace depth at every character of `body`, counting only code braces."""
    depths = [0] * (len(body) + 1)
    depth = 0
    for index, char in enumerate(body):
        depths[index] = depth
        if mask[index]:
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                depths[index] = depth
    depths[len(body)] = depth
    return depths


def attribute_expression(body, attribute, top_level=False):
    """The right-hand side of `attribute = ...`, whitespace-insensitive.

    A bracketed or braced value spanning several lines is returned whole; a
    value written on the line below its `=` is picked up from there; any other
    value runs to the end of its line. Returns None when the attribute is
    absent from this block.

    With top_level=True only an assignment at brace depth zero of `body`
    counts, so a `count` or `for_each` inside a nested `dynamic` block is not
    mistaken for the resource's own gate. That mistake is not hypothetical: the
    action group carries `count` at its own level and a `dynamic
    "email_receiver"` with its own `for_each`, and reading both made an earlier
    version of this guard report the resource as unresolvable."""
    mask = code_mask(body)
    depths = _depths(body, mask) if top_level else None
    for match in re.finditer(rf"(?m)^[ \t]*{re.escape(attribute)}[ \t]*=[ \t]*", body):
        if not mask[match.start()]:
            continue
        if top_level and depths[match.start()] != 0:
            continue
        start = match.end()
        if start < len(body) and body[start] in "[{":
            closer = {"[": "]", "{": "}"}[body[start]]
            end = _matching_brace(body, mask, start, body[start], closer)
            if end is None:
                raise CannotResolve(f"`{attribute}` has an unbalanced {body[start]}")
            return collapse(body[start : end + 1])
        rest = body[start:]
        line, separator, remainder = rest.partition("\n")
        if collapse(line) == "" and separator:
            # `name =` with the value on the next line. Taking the empty
            # remainder of this line would read as "set to nothing", which is
            # how an earlier version of this guard mis-described a null.
            stripped = remainder.lstrip()
            if stripped[:1] in ("[", "{"):
                absolute = start + len(line) + 1 + (len(remainder) - len(stripped))
                closer = {"[": "]", "{": "}"}[stripped[0]]
                end = _matching_brace(body, mask, absolute, stripped[0], closer)
                if end is None:
                    raise CannotResolve(f"`{attribute}` has an unbalanced {stripped[0]}")
                return collapse(body[absolute : end + 1])
            return collapse(stripped.split("\n", 1)[0])
        return collapse(line)
    return None


def collapse(expression):
    """Collapse all whitespace, including newlines, to single spaces, and strip
    trailing commas, so alignment and line breaks never change a result."""
    text = re.sub(r"\s+", " ", expression).strip()
    return text.rstrip(",").strip()


def documents(directory):
    """Every .tf file in one directory, concatenated (locals, variables and
    resources of a module or root are visible to each other)."""
    return "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted(directory.glob("*.tf"))
        if ".terraform" not in path.parts
    )


def terraform_files():
    return sorted(
        path for path in TERRAFORM_DIR.rglob("*.tf") if ".terraform" not in path.parts
    )


# ─── Terraform shapes ────────────────────────────────────────────────────────

LOCAL_DEFINITION = re.compile(r"(?m)^[ \t]*([A-Za-z_][A-Za-z0-9_-]*)[ \t]*=[ \t]*")


def locals_table(text):
    """local name -> expression, across every `locals {}` block in `text`."""
    table = {}
    for _, body in blocks(text, LOCALS_HEADER):
        mask = code_mask(body)
        for match in LOCAL_DEFINITION.finditer(body):
            if not mask[match.start()]:
                continue
            name = match.group(1)
            value = attribute_expression(body, name)
            if value is not None:
                table[name] = value
    return table


def variable_defaults(text):
    """variable name -> (has default, collapsed default expression)."""
    table = {}
    for match, body in blocks(text, VARIABLE_HEADER):
        default = attribute_expression(body, "default")
        table[match.group("name")] = (default is not None, default)
    return table


def resources(text, wanted_types=None):
    """(type, name, body) for every resource block, optionally filtered."""
    found = []
    for match, body in blocks(text, RESOURCE_HEADER):
        kind = match.group("type")
        if wanted_types is None or kind in wanted_types:
            found.append((kind, match.group("name"), body))
    return found


def module_arguments(text, module_name):
    """argument -> collapsed expression for one `module "<name>"` block, or None
    when the root declares no such module."""
    for match, body in blocks(text, MODULE_HEADER):
        if match.group("name") != module_name:
            continue
        arguments = {}
        mask = code_mask(body)
        for definition in LOCAL_DEFINITION.finditer(body):
            if not mask[definition.start()]:
                continue
            name = definition.group(1)
            arguments[name] = attribute_expression(body, name)
        return arguments
    return None


# ─── Expression evaluation (the documented grammar, nothing else) ────────────

QUOTED = re.compile(r'^"(?:[^"\\]|\\.)*"$')
NUMBER = re.compile(r"^-?\d+(?:\.\d+)?$")
VAR_REFERENCE = re.compile(r"^var\.([A-Za-z_][A-Za-z0-9_-]*)$")
LOCAL_REFERENCE = re.compile(r"^local\.([A-Za-z_][A-Za-z0-9_-]*)$")
MODULE_OUTPUT = re.compile(
    r"^module\.([A-Za-z_][A-Za-z0-9_-]*)\.([A-Za-z_][A-Za-z0-9_-]*)$"
)
RESOURCE_REFERENCE = re.compile(
    r"^(?P<type>[A-Za-z_][A-Za-z0-9_]*)\.(?P<name>[A-Za-z_][A-Za-z0-9_-]*)"
    r"(?:\[[^\]]*\])?\.(?P<attribute>[A-Za-z_][A-Za-z0-9_.-]*)$"
)


def split_top_level(expression, operator):
    """Split on `operator` at bracket depth zero, outside strings."""
    mask = code_mask(expression)
    parts, depth, start, index = [], 0, 0, 0
    width = len(operator)
    while index < len(expression):
        char = expression[index]
        if mask[index]:
            if char in "([{":
                depth += 1
            elif char in ")]}":
                depth -= 1
            elif depth == 0 and expression.startswith(operator, index):
                parts.append(expression[start:index])
                index += width
                start = index
                continue
        index += 1
    parts.append(expression[start:])
    return [part.strip() for part in parts]


def unwrap(expression):
    expression = expression.strip()
    while expression.startswith("(") and expression.endswith(")"):
        mask = code_mask(expression)
        if _matching_brace(expression, mask, 0, "(", ")") != len(expression) - 1:
            break
        expression = expression[1:-1].strip()
    return expression


def truthy(expression, environment):
    """Evaluate a boolean expression to True or False, or raise CannotResolve."""
    expression = unwrap(expression)
    for operator, combine in (("||", any), ("&&", all)):
        parts = split_top_level(expression, operator)
        if len(parts) > 1:
            return combine(truthy(part, environment) for part in parts)
    if expression.startswith("!") and not expression.startswith("!="):
        return not truthy(expression[1:], environment)
    for operator, expected in (("!=", False), ("==", True)):
        sides = split_top_level(expression, operator)
        if len(sides) == 2:
            left, right = sides
            if right == "null":
                return (value(left, environment) is NULL) is expected
            if right == '""':
                resolved = value(left, environment)
                if resolved is PRESENT:
                    # A module output: present, and the guard cannot know
                    # whether it is the empty string.
                    raise CannotResolve(
                        f"comparison of a module output against \"\": {expression}"
                    )
                return (resolved == "") is expected
            raise CannotResolve(
                f"comparison against `{right}`, only `null` and `\"\"` are "
                f"supported: {expression}"
            )
    resolved = value(expression, environment)
    if resolved is True or resolved is False:
        return resolved
    raise CannotResolve(f"not a boolean this guard can resolve: {expression}")


def value(expression, environment):
    """Resolve one value expression to True, False, NULL, PRESENT or a string."""
    expression = unwrap(expression)
    if expression == "true":
        return True
    if expression == "false":
        return False
    if expression == "null":
        return NULL
    if QUOTED.match(expression):
        return expression[1:-1]
    if NUMBER.match(expression):
        return expression
    match = VAR_REFERENCE.match(expression)
    if match:
        if match.group(1) not in environment:
            raise CannotResolve(f"var.{match.group(1)} has no resolvable value")
        resolved = environment[match.group(1)]
        if resolved is UNRESOLVED:
            raise CannotResolve(f"var.{match.group(1)} is unresolved")
        return resolved
    if MODULE_OUTPUT.match(expression):
        # An output of another module in the same root. Offline the guard cannot
        # know its content; it knows an output reading a resource attribute is
        # not null. Recorded by unresolved_module_outputs() so it stays visible.
        return PRESENT
    raise CannotResolve(f"outside this guard's grammar: {expression}")


# ─── 1. Delivery: no alert may point at nothing ──────────────────────────────

TERNARY = re.compile(r"^(?P<cond>.+?)\s*\?\s*(?P<then>.+?)\s*:\s*(?P<other>.+)$")


def _branches(expression, local_table, seen=()):
    """Every value `expression` can take, as a list of collapsed texts.

    Follows one `local.` reference at a time and both arms of a ternary, so a
    null or empty-list branch hidden behind a local is still found."""
    expression = unwrap(expression)
    match = LOCAL_REFERENCE.match(expression)
    if match:
        name = match.group(1)
        if name in seen:
            raise CannotResolve(f"local.{name} is self-referential")
        if name not in local_table:
            raise CannotResolve(f"local.{name} is not defined in this directory")
        return _branches(local_table[name], local_table, seen + (name,))
    ternary = TERNARY.match(expression)
    if ternary:
        return _branches(ternary.group("then"), local_table, seen) + _branches(
            ternary.group("other"), local_table, seen
        )
    return [expression]


def _is_empty(text):
    return (
        re.fullmatch(r"\[\s*\]", text) is not None
        or re.fullmatch(r"\{\s*\}", text) is not None
        or text in ("null", '""')
    )


def _action_blocks(body):
    """(label, body) for each `action {}` and each `dynamic "action"` content."""
    found = []
    for index, (_, action_body) in enumerate(blocks(body, ACTION_HEADER)):
        found.append((f"action[{index}]", action_body, None))
    for index, (_, dynamic_body) in enumerate(blocks(body, DYNAMIC_ACTION_HEADER)):
        for_each = attribute_expression(dynamic_body, "for_each")
        contents = list(blocks(dynamic_body, CONTENT_HEADER))
        inner = contents[0][1] if contents else ""
        found.append((f'dynamic "action"[{index}]', inner, for_each))
    return found


def delivery_findings(text, local_table, action_group_names=None):
    """Findings about how the alerts in one .tf document reach a person."""
    if action_group_names is None:
        action_group_names = {
            name for _, name, _ in resources(text, {ACTION_GROUP_TYPE})
        }
    findings = []
    for kind, name, body in resources(text, {ALERT_TYPE}):
        label = f"{kind}.{name}"
        actions = _action_blocks(body)
        if not actions:
            findings.append(
                f"{label}: no `action` block, so the alert changes state and "
                "notifies nobody"
            )
            continue
        for sublabel, action_body, for_each in actions:
            where = f"{label}.{sublabel}"
            if for_each is not None:
                try:
                    empty = [b for b in _branches(for_each, local_table) if _is_empty(b)]
                except CannotResolve as error:
                    findings.append(
                        f"{where}: CANNOT RESOLVE OFFLINE — for_each {error}; a "
                        "human must confirm it is never empty"
                    )
                    continue
                if empty:
                    findings.append(
                        f"{where}: for_each resolves to an empty collection "
                        f"({' or '.join(empty)}), so the alert notifies nobody"
                    )
                    continue
            try:
                expression = attribute_expression(action_body, "action_group_id")
            except CannotResolve as error:
                findings.append(f"{where}: CANNOT RESOLVE OFFLINE — {error}")
                continue
            if expression is None:
                findings.append(
                    f"{where}: no `action_group_id`, so the alert notifies nobody"
                )
                continue
            try:
                branches = _branches(expression, local_table)
            except CannotResolve as error:
                findings.append(
                    f"{where}: CANNOT RESOLVE OFFLINE — {error}; a human must "
                    "confirm it is never empty"
                )
                continue
            empty = [branch for branch in branches if _is_empty(branch)]
            if empty:
                findings.append(
                    f"{where}: `action_group_id` resolves to "
                    f"{' or '.join(empty)}, so the alert notifies nobody"
                )
                continue
            for branch in branches:
                reference = RESOURCE_REFERENCE.match(unwrap(branch))
                if not reference or reference.group("type") != ACTION_GROUP_TYPE:
                    findings.append(
                        f"{where}: `action_group_id` is `{branch}`, not a direct "
                        f"reference to an {ACTION_GROUP_TYPE} resource"
                    )
                elif (
                    action_group_names
                    and reference.group("name") not in action_group_names
                ):
                    findings.append(
                        f"{where}: `action_group_id` names "
                        f"{ACTION_GROUP_TYPE}.{reference.group('name')}, which this "
                        "directory does not declare"
                    )
    return findings


# ─── 2. Reachability: can the root actually create the resource? ─────────────


def module_environment(root_text, module_text, module_name):
    """Values for the module's variables as the root configures them.

    A variable the root does not pass takes the module's declared default; a
    variable with neither is UNRESOLVED, which makes any gate using it fail."""
    arguments = module_arguments(root_text, module_name) or {}
    root_defaults = variable_defaults(root_text)
    module_defaults = variable_defaults(module_text)

    def root_value(expression):
        match = VAR_REFERENCE.match(unwrap(expression))
        if match:
            has_default, default = root_defaults.get(match.group(1), (False, None))
            if not has_default:
                return UNRESOLVED
            try:
                return value(default, {})
            except CannotResolve:
                return UNRESOLVED
        try:
            return value(expression, {})
        except CannotResolve:
            return UNRESOLVED

    environment = {}
    for name, (has_default, default) in module_defaults.items():
        if name in arguments:
            environment[name] = root_value(arguments[name])
        elif has_default:
            try:
                environment[name] = value(default, {})
            except CannotResolve:
                environment[name] = UNRESOLVED
        else:
            environment[name] = UNRESOLVED
    return environment


def unresolved_module_outputs(root_text, module_name):
    """Arguments the root supplies from another module's output. The guard
    treats these as present and not null; the test prints them."""
    arguments = module_arguments(root_text, module_name) or {}
    return {
        name: expression
        for name, expression in arguments.items()
        if expression and MODULE_OUTPUT.match(unwrap(expression))
    }


MAP_LITERAL = re.compile(r"^\{\s*\}$")


def _created_count(expression, environment, local_table):
    ternary = TERNARY.match(expression)
    if ternary:
        then, other = ternary.group("then").strip(), ternary.group("other").strip()
        if {then, other} != {"1", "0"}:
            raise CannotResolve(f"count branches are not 1 and 0: {expression}")
        chosen = then if truthy(ternary.group("cond"), environment) else other
        return chosen == "1"
    if expression in ("0", "1"):
        return expression == "1"
    raise CannotResolve(f"count expression outside the grammar: {expression}")


def _created_for_each(expression, environment, local_table, seen=()):
    expression = unwrap(expression)
    match = LOCAL_REFERENCE.match(expression)
    if match:
        name = match.group(1)
        if name in seen or name not in local_table:
            raise CannotResolve(f"local.{name} is not resolvable here")
        return _created_for_each(
            local_table[name], environment, local_table, seen + (name,)
        )
    ternary = TERNARY.match(expression)
    if ternary:
        chosen = (
            ternary.group("then")
            if truthy(ternary.group("cond"), environment)
            else ternary.group("other")
        )
        return _created_for_each(chosen, environment, local_table, seen)
    if MAP_LITERAL.match(expression):
        return False
    if expression.startswith("{"):
        return True
    raise CannotResolve(f"for_each expression outside the grammar: {expression}")


def reachability_findings(module_text, environment, local_table):
    """Resources of a gated type that the given environment never creates."""
    findings = []
    for kind, name, body in resources(module_text, set(GATED_TYPES)):
        label = f"{kind}.{name}"
        try:
            count = attribute_expression(body, "count", top_level=True)
            for_each = attribute_expression(body, "for_each", top_level=True)
            if count is not None and for_each is not None:
                raise CannotResolve("both count and for_each are set")
            if count is not None:
                created = _created_count(count, environment, local_table)
                gate = f"count = {count}"
            elif for_each is not None:
                created = _created_for_each(for_each, environment, local_table)
                gate = f"for_each = {for_each}"
            else:
                created, gate = True, "ungated"
        except CannotResolve as error:
            findings.append(f"{label}: CANNOT RESOLVE OFFLINE — {error}")
            continue
        if not created:
            findings.append(
                f"{label}: declared but never created under this root's defaults ({gate})"
            )
    return findings


# ─── 3. Wiring ───────────────────────────────────────────────────────────────


def wiring_findings(root_text, module_name="observability"):
    arguments = module_arguments(root_text, module_name)
    if arguments is None:
        return [f'no module "{module_name}" block in this root']
    findings = []
    for required in REQUIRED_MODULE_ARGUMENTS:
        if required not in arguments:
            findings.append(
                f"the root does not pass `{required}` to module.{module_name}, so the "
                "module default decides it and the root cannot be configured"
            )
    for argument in MODULE_OUTPUT_ARGUMENTS:
        expression = arguments.get(argument)
        if expression is not None and not MODULE_OUTPUT.match(unwrap(expression)):
            findings.append(
                f"`{argument}` is `{expression}`, not an output of another module"
            )
    return findings


# ─── 4. The receiver ─────────────────────────────────────────────────────────


def _email_receiver_blocks(body):
    found = []
    for index, (_, receiver) in enumerate(blocks(body, EMAIL_RECEIVER_HEADER)):
        found.append((f"email_receiver[{index}]", receiver))
    for index, (_, dynamic_body) in enumerate(blocks(body, DYNAMIC_EMAIL_HEADER)):
        contents = list(blocks(dynamic_body, CONTENT_HEADER))
        if contents:
            found.append((f'dynamic "email_receiver"[{index}]', contents[0][1]))
    return found


ITERATOR_VALUE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\.value$")


def receiver_findings(module_text):
    """Findings about how the action group reaches a person."""
    findings = []
    groups = resources(module_text, {ACTION_GROUP_TYPE})
    if not groups:
        findings.append(
            f"the module declares no {ACTION_GROUP_TYPE}, so no alert can reach "
            "anybody"
        )
        return findings
    if len(groups) > 1:
        findings.append(
            f"the module declares {len(groups)} action groups; the alerts name one, "
            "so the others are orphans"
        )
    module_variables = variable_defaults(module_text)
    for _, name, body in groups:
        label = f"{ACTION_GROUP_TYPE}.{name}"
        receivers = _email_receiver_blocks(body)
        if not receivers:
            findings.append(
                f"{label}: no email_receiver, so the action group delivers to nobody"
            )
            continue
        for sublabel, receiver in receivers:
            where = f"{label}.{sublabel}"
            address = attribute_expression(receiver, "email_address")
            if address is None:
                findings.append(f"{where}: no email_address")
                continue
            unwrapped = unwrap(address)
            if ITERATOR_VALUE.match(unwrapped):
                # A dynamic block iterating the address variable; the for_each
                # is checked below.
                continue
            match = VAR_REFERENCE.match(unwrapped)
            if not match:
                findings.append(
                    f"{where}: email_address is `{address}`, not a module variable; "
                    "this repository never hardcodes a value at a call site"
                )
                continue
            if match.group(1) not in module_variables:
                findings.append(
                    f"{where}: email_address reads var.{match.group(1)}, which the "
                    "module does not declare"
                )
        for _, dynamic_body in blocks(body, DYNAMIC_EMAIL_HEADER):
            for_each = attribute_expression(dynamic_body, "for_each")
            if for_each is None:
                findings.append(f"{label}: dynamic email_receiver has no for_each")
                continue
            if f"var.{EMAIL_VARIABLE}" not in for_each:
                findings.append(
                    f"{label}: dynamic email_receiver iterates `{for_each}`, which "
                    f"does not read var.{EMAIL_VARIABLE}"
                )
    return findings


# ─── 5. Metric names ─────────────────────────────────────────────────────────


def metric_findings(module_text):
    findings = []
    declared = {name for _, name, _ in resources(module_text, {ALERT_TYPE})}
    for pinned in sorted(PINNED_METRICS):
        if pinned not in declared:
            findings.append(
                f"{ALERT_TYPE}.{pinned} is pinned by this guard but no longer declared"
            )
    for _, name, body in resources(module_text, {ALERT_TYPE}):
        label = f"{ALERT_TYPE}.{name}"
        expected = PINNED_METRICS.get(name)
        criteria = list(blocks(body, CRITERIA_HEADER))
        if not criteria:
            findings.append(f"{label}: no criteria block")
            continue
        if expected is None:
            findings.append(
                f"{label}: declares a metric this guard does not pin; add it to "
                "PINNED_METRICS with the documentation reference that confirms it"
            )
            continue
        for _, criterion in criteria:
            observed = tuple(
                attribute_expression(criterion, field)
                for field in ("metric_namespace", "metric_name", "aggregation", "operator")
            )
            cleaned = tuple(
                None if item is None else item.strip('"') for item in observed
            )
            if cleaned != expected:
                findings.append(
                    f"{label}: criteria is {cleaned}, pinned as {expected}. "
                    "terraform validate cannot check a metric name; confirm the "
                    "change against the Microsoft metric reference and update "
                    "PINNED_METRICS in the same commit"
                )
    return findings


# ─── 6. Deploy-time wiring ───────────────────────────────────────────────────


# The three properties a workload plan step must have, each with the sentence
# that says what goes wrong when it does not.
WIRING_CHECKS = (
    (
        "VAR_ALARM_NOTIFICATION_EMAIL: ${{ vars.%s }}" % DEPLOY_VARIABLE,
        f"does not read vars.{DEPLOY_VARIABLE} into the step environment",
    ),
    (
        'ALARM_NOTIFICATION_EMAIL=$(optional_var "$VAR_ALARM_NOTIFICATION_EMAIL")',
        "does not resolve the address through optional_var, so an unset "
        "repository variable reaches Terraform as the literal string it was "
        "given rather than as empty",
    ),
    (
        '-var="alarm_notification_email=${ALARM_NOTIFICATION_EMAIL}"',
        "does not pass alarm_notification_email to the workload plan, so this "
        "path plans a different value from the others and every run reports "
        "a change",
    ),
)

JOB_LINE = re.compile(r"^  (?P<job>[A-Za-z0-9_.\-]+):[ \t]*$", re.M)
STEP_LINE = re.compile(r"^[ \t]*-[ \t]+name:[ \t]", re.M)
WORKING_DIRECTORY = re.compile(r"^[ \t]*working-directory:[ \t]*(?P<value>\S.*?)[ \t]*$", re.M)


def strip_yaml_comments(text):
    """Drop `#` comments so a commented-out line cannot satisfy a check.

    Whole-line comments go entirely. An inline comment is cut at the first `#`
    that follows whitespace outside a quoted run. This is a lexer for comments,
    not for YAML: it is deliberately conservative, and the only cost of being
    wrong is a finding, never a silent pass.
    """
    out = []
    for line in text.split("\n"):
        if line.lstrip().startswith("#"):
            out.append("")
            continue
        single = double = False
        cut = None
        for index, character in enumerate(line):
            if character == "'" and not double:
                single = not single
            elif character == '"' and not single:
                double = not double
            elif character == "#" and not single and not double:
                if index == 0 or line[index - 1] in " \t":
                    cut = index
                    break
        out.append(line if cut is None else line[:cut].rstrip())
    return "\n".join(out)


def workload_plan_steps(text):
    """Every step in `text` that runs `terraform plan` in a workload root.

    A step owns the lines from its `- name:` to the next step's. Its working
    directory is its own `working-directory:` when it declares one, and the
    job's `defaults.run.working-directory` otherwise - which is why a plan step
    that inherits a platform default is not counted, and one that inherits a
    workload default is. Counting substrings over the whole file instead would
    let the three lines sit in any step, or in a comment, and still pass.
    """
    code = strip_yaml_comments(text)
    jobs = [match.start() for match in JOB_LINE.finditer(code)]
    if not jobs:
        jobs = [0]
    bounds = jobs + [len(code)]
    steps = []
    for start, end in zip(bounds, bounds[1:]):
        job = code[start:end]
        offsets = [match.start() for match in STEP_LINE.finditer(job)]
        header = job[: offsets[0]] if offsets else job
        header_directory = WORKING_DIRECTORY.findall(header)
        default = header_directory[-1] if header_directory else None
        for first, last in zip(offsets, offsets[1:] + [len(job)]):
            body = job[first:last]
            if "terraform plan" not in body:
                continue
            own = WORKING_DIRECTORY.search(body)
            directory = own.group("value") if own else default
            if directory is None:
                continue
            if directory.rstrip("/").endswith("/workload"):
                steps.append((body.split("\n", 1)[0].strip(), body))
    return steps


def workflow_text_findings(name, text, expected_paths):
    steps = workload_plan_steps(text)
    findings = []
    for title, body in steps:
        for needle, complaint in WIRING_CHECKS:
            if needle not in body:
                findings.append(f"{name}: the step `{title}` {complaint}")
    if len(steps) < expected_paths:
        findings.append(
            f"{name}: found {len(steps)} workload plan step(s), expected at "
            f"least {expected_paths}. A path that is no longer recognised is "
            "a path this guard stopped checking, which is the same as one that "
            "was never wired"
        )
    return findings


def workflow_findings(name, expected_paths):
    path = WORKFLOWS / name
    if not path.exists():
        return [f"{name}: missing"]
    return workflow_text_findings(name, path.read_text(encoding="utf-8"), expected_paths)


# ─── Tests over the real tree ────────────────────────────────────────────────


class RepositoryTests(unittest.TestCase):
    def test_no_alert_anywhere_can_notify_nobody(self):
        files = terraform_files()
        self.assertTrue(files, f"no .tf files found under {TERRAFORM_DIR}")
        checked = 0
        for path in files:
            text = path.read_text(encoding="utf-8")
            if not resources(text, {ALERT_TYPE}):
                continue
            checked += 1
            directory = documents(path.parent)
            names = {name for _, name, _ in resources(directory, {ACTION_GROUP_TYPE})}
            findings = delivery_findings(text, locals_table(directory), names)
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))
        self.assertTrue(checked, f"no {ALERT_TYPE} found to check")

    def test_every_alert_and_the_action_group_are_created_by_both_workload_roots(self):
        module_text = documents(OBSERVABILITY)
        local_table = locals_table(module_text)
        gated = resources(module_text, set(GATED_TYPES))
        self.assertTrue(gated, "the observability module declares no alerts")
        for root in WORKLOAD_ROOTS:
            with self.subTest(root=root.parent.name):
                root_text = documents(root)
                assumed = unresolved_module_outputs(root_text, "observability")
                if assumed:
                    print(
                        f"\n  [{root.parent.name}] resolved as present-and-not-null, "
                        "not evaluated offline: "
                        + ", ".join(f"{k} = {v}" for k, v in sorted(assumed.items()))
                    )
                environment = module_environment(root_text, module_text, "observability")
                findings = reachability_findings(module_text, environment, local_table)
                self.assertEqual(findings, [], "\n".join(findings))

    def test_both_workload_roots_wire_every_pinned_argument(self):
        for root in WORKLOAD_ROOTS:
            with self.subTest(root=root.parent.name):
                findings = wiring_findings(documents(root))
                self.assertEqual(findings, [], "\n".join(findings))

    def test_the_action_group_has_a_receiver_fed_by_a_variable(self):
        findings = receiver_findings(documents(OBSERVABILITY))
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_address_variable_is_declared_empty_in_the_module_and_both_roots(self):
        # Declared with an empty default everywhere: an appliance deployed
        # without an address must still apply. The action group and the alert
        # actions are NOT gated on it — that is the recorded decision for #80.
        for directory, name in (
            (OBSERVABILITY, EMAIL_VARIABLE),
            (WORKLOAD_ROOTS[0], ROOT_EMAIL_VARIABLE),
            (WORKLOAD_ROOTS[1], ROOT_EMAIL_VARIABLE),
        ):
            with self.subTest(directory=directory.relative_to(ROOT).as_posix()):
                declared = variable_defaults(documents(directory))
                self.assertIn(name, declared)
                has_default, default = declared[name]
                self.assertTrue(has_default, f"var.{name} has no default")
                self.assertEqual(default, '""')

    def test_no_alert_carries_a_literal_address(self):
        for path in terraform_files():
            text = path.read_text(encoding="utf-8")
            mask = code_mask(text)
            for match in re.finditer(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text):
                if mask[match.start()]:
                    self.fail(
                        f"{path.relative_to(ROOT).as_posix()}: literal address "
                        f"{match.group(0)!r} in HCL code; the recipient is a "
                        "deploy-time variable, and an address in the repository is "
                        "personal data in every clone"
                    )

    def test_every_metric_matches_the_pinned_table(self):
        findings = metric_findings(documents(OBSERVABILITY))
        self.assertEqual(findings, [], "\n".join(findings))

    def test_every_workload_plan_path_passes_the_address(self):
        for name, expected in sorted(WORKLOAD_PLAN_PATHS.items()):
            with self.subTest(workflow=name):
                findings = workflow_findings(name, expected)
                self.assertEqual(findings, [], "\n".join(findings))


# ─── Negative self-tests: each is a real defect shape, or a way past an
#     earlier version of this guard ─────────────────────────────────────────

# ─── Workflow fixtures for the step-anchored parsing self-tests ─────────────

_WIRED_ENV = """        env:
          VAR_ALARM_NOTIFICATION_EMAIL: ${{ vars.CNA_ALARM_NOTIFICATION_EMAIL }}
        run: |
          ALARM_NOTIFICATION_EMAIL=$(optional_var "$VAR_ALARM_NOTIFICATION_EMAIL")
          terraform plan -out=tfplan \\
            -var="alarm_notification_email=${ALARM_NOTIFICATION_EMAIL}"
"""

# Every line the guard looks for is in the file, three times over, and the
# workload step has none of them.
WIRED_PLATFORM_ONLY = (
    """jobs:
  plan:
    steps:
      - name: Terraform plan (platform)
        working-directory: infra/terraform/environments/dev/platform
"""
    + _WIRED_ENV
    + """      - name: Terraform plan (workload)
        working-directory: infra/terraform/environments/dev/workload
        run: |
          terraform plan -out=tfplan
"""
)

WIRED_BUT_COMMENTED = (
    """jobs:
  plan:
    steps:
      - name: Terraform plan (workload)
        working-directory: infra/terraform/environments/dev/workload
        env:
          VAR_ALARM_NOTIFICATION_EMAIL: ${{ vars.CNA_ALARM_NOTIFICATION_EMAIL }}
        run: |
          ALARM_NOTIFICATION_EMAIL=$(optional_var "$VAR_ALARM_NOTIFICATION_EMAIL")
          terraform plan -out=tfplan \\
            # -var="alarm_notification_email=${ALARM_NOTIFICATION_EMAIL}"
"""
)

WIRED_BY_JOB_DEFAULT = (
    """jobs:
  plan:
    defaults:
      run:
        working-directory: infra/terraform/environments/dev/workload
    steps:
      - name: Terraform plan
"""
    + _WIRED_ENV
)

PLATFORM_BY_JOB_DEFAULT = """jobs:
  plan:
    defaults:
      run:
        working-directory: infra/terraform/environments/dev/platform
    steps:
      - name: Terraform plan
        run: terraform plan -out=tfplan
"""

ALERT = """resource "azurerm_monitor_metric_alert" "x" {
  name = "x"
%s}
"""
GROUP_NAMES = {"alerts"}


class GuardCatchesTheDefectTests(unittest.TestCase):
    # ─── delivery ────────────────────────────────────────────────────────────

    def test_catches_an_alert_with_no_action_block(self):
        findings = delivery_findings(ALERT % "", {}, GROUP_NAMES)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("no `action` block", findings[0])

    def test_catches_an_action_block_with_no_action_group_id(self):
        findings = delivery_findings(ALERT % "  action {\n  }\n", {}, GROUP_NAMES)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("no `action_group_id`", findings[0])

    def test_catches_a_null_action_group_id_behind_a_local(self):
        text = ALERT % "  action {\n    action_group_id = local.group\n  }\n"
        table = {"group": 'var.enabled ? azurerm_monitor_action_group.alerts[0].id : null'}
        findings = delivery_findings(text, table, GROUP_NAMES)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("notifies nobody", findings[0])

    def test_catches_a_dynamic_action_that_can_iterate_nothing(self):
        text = ALERT % (
            '  dynamic "action" {\n'
            "    for_each = var.notify ? [1] : []\n"
            "    content {\n"
            "      action_group_id = azurerm_monitor_action_group.alerts[0].id\n"
            "    }\n"
            "  }\n"
        )
        findings = delivery_findings(text, {}, GROUP_NAMES)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("empty collection", findings[0])

    def test_catches_an_action_group_id_that_is_not_an_action_group(self):
        text = ALERT % (
            "  action {\n    action_group_id = azurerm_monitor_action_rule.x.id\n  }\n"
        )
        findings = delivery_findings(text, {}, GROUP_NAMES)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("not a direct reference", findings[0])

    def test_catches_an_action_group_the_directory_does_not_declare(self):
        text = ALERT % (
            "  action {\n    action_group_id = azurerm_monitor_action_group.gone[0].id\n  }\n"
        )
        findings = delivery_findings(text, {}, GROUP_NAMES)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("does not declare", findings[0])

    def test_accepts_the_real_shape(self):
        text = ALERT % (
            "  action {\n    action_group_id = azurerm_monitor_action_group.alerts[0].id\n  }\n"
        )
        self.assertEqual(delivery_findings(text, {}, GROUP_NAMES), [])

    def test_an_unreadable_action_expression_fails_and_is_named(self):
        text = ALERT % (
            "  action {\n    action_group_id = one(concat(local.a, local.b))\n  }\n"
        )
        findings = delivery_findings(text, {}, GROUP_NAMES)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("not a direct reference", findings[0])

    def test_alignment_and_line_breaks_do_not_hide_a_null(self):
        text = ALERT % "  action {\n    action_group_id=\n      null\n  }\n"
        findings = delivery_findings(text, {}, GROUP_NAMES)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("notifies nobody", findings[0])

    def test_a_nested_dynamic_for_each_is_not_read_as_the_resource_gate(self):
        # The action group carries `count` at its own level and a nested
        # `dynamic "email_receiver"` with its own `for_each`. Reading both made
        # an earlier version of this guard call the resource unresolvable,
        # which would have failed the build for the correct configuration.
        module = (
            'variable "enable_alerts" {\n  type = bool\n  default = true\n}\n'
            'variable "alert_notification_email" {\n  type = string\n  default = ""\n}\n'
            'resource "azurerm_monitor_action_group" "alerts" {\n'
            "  count = var.enable_alerts ? 1 : 0\n"
            '  dynamic "email_receiver" {\n'
            '    for_each = var.alert_notification_email != "" ? [var.alert_notification_email] : []\n'
            "    content {\n      email_address = email_receiver.value\n    }\n"
            "  }\n}\n"
        )
        body = resources(module, {ACTION_GROUP_TYPE})[0][2]
        self.assertEqual(
            attribute_expression(body, "count", top_level=True), "var.enable_alerts ? 1 : 0"
        )
        self.assertIsNone(attribute_expression(body, "for_each", top_level=True))
        self.assertEqual(
            reachability_findings(
                module,
                {"enable_alerts": True, "alert_notification_email": ""},
                {},
            ),
            [],
        )

    def test_a_commented_out_action_is_not_read_as_set(self):
        text = ALERT % (
            "  # action {\n"
            "  #   action_group_id = azurerm_monitor_action_group.alerts[0].id\n"
            "  # }\n"
        )
        findings = delivery_findings(text, {}, GROUP_NAMES)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("no `action` block", findings[0])

    # ─── reachability ────────────────────────────────────────────────────────

    MODULE = (
        'variable "enable_alerts" {\n  type = bool\n  default = false\n}\n'
        'variable "alert_target_postgres_server_id" {\n  type = string\n  default = null\n}\n'
        'resource "azurerm_monitor_action_group" "alerts" {\n'
        "  count = var.enable_alerts ? 1 : 0\n}\n"
        'resource "azurerm_monitor_metric_alert" "postgres_cpu" {\n'
        "  count = var.enable_alerts && var.alert_target_postgres_server_id != null ? 1 : 0\n}\n"
    )

    def _findings_for(self, root_text, module=None):
        module = self.MODULE if module is None else module
        return reachability_findings(
            module,
            module_environment(root_text, module, "observability"),
            locals_table(module),
        )

    def test_catches_the_root_that_passes_nothing(self):
        root = 'module "observability" {\n  source = "../../../modules/observability"\n}\n'
        findings = self._findings_for(root)
        self.assertEqual(len(findings), 2, findings)
        self.assertTrue(all("never created" in f for f in findings))

    def test_a_root_that_wires_everything_creates_everything(self):
        root = (
            'module "observability" {\n'
            "  enable_alerts                   = true\n"
            "  alert_target_postgres_server_id = module.database.server_id\n}\n"
        )
        self.assertEqual(self._findings_for(root), [])
        self.assertEqual(
            unresolved_module_outputs(root, "observability"),
            {"alert_target_postgres_server_id": "module.database.server_id"},
        )

    def test_a_root_variable_defaulting_false_still_fails(self):
        # The symptom moves into the root; the guard must still see it.
        root = (
            'variable "enable_alerts" {\n  type = bool\n  default = false\n}\n'
            'module "observability" {\n'
            "  enable_alerts                   = var.enable_alerts\n"
            "  alert_target_postgres_server_id = module.database.server_id\n}\n"
        )
        findings = self._findings_for(root)
        self.assertEqual(len(findings), 2, findings)

    def test_a_gate_outside_the_grammar_fails_loudly(self):
        module = (
            'resource "azurerm_monitor_metric_alert" "a" {\n'
            "  count = length(var.scopes) > 0 ? 1 : 0\n}\n"
        )
        findings = reachability_findings(module, {"scopes": UNRESOLVED}, {})
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("CANNOT RESOLVE OFFLINE", findings[0])

    def test_a_for_each_gated_to_an_empty_map_is_a_finding(self):
        module = (
            'variable "enable_alerts" {\n  type = bool\n  default = false\n}\n'
            "locals {\n"
            '  apps = {\n    web = "w"\n  }\n'
            "  alerted_apps = var.enable_alerts ? local.apps : {}\n"
            "}\n"
            'resource "azurerm_monitor_metric_alert" "apps" {\n'
            "  for_each = local.alerted_apps\n}\n"
        )
        root = 'module "observability" {\n  source = "x"\n}\n'
        findings = self._findings_for(root, module)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("never created", findings[0])

    # ─── wiring ──────────────────────────────────────────────────────────────

    def test_a_root_missing_an_argument_is_a_finding(self):
        root = 'module "observability" {\n  enable_alerts = true\n}\n'
        findings = wiring_findings(root)
        self.assertEqual(len(findings), len(REQUIRED_MODULE_ARGUMENTS) - 1, findings)

    def test_a_hardcoded_alert_target_is_a_finding(self):
        root = (
            'module "observability" {\n'
            "  enable_alerts                     = true\n"
            "  alert_notification_email          = var.alarm_notification_email\n"
            '  alert_target_postgres_server_id   = "/subscriptions/x/psql"\n'
            "  alert_target_frontdoor_profile_id = module.security.frontdoor_profile_id\n"
            "  alert_target_container_app_web_id = module.compute.web_id\n"
            "  alert_target_container_app_api_id = module.compute.api_id\n}\n"
        )
        findings = wiring_findings(root)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("not an output of another module", findings[0])

    # ─── receiver ────────────────────────────────────────────────────────────

    def test_no_action_group_is_a_finding(self):
        findings = receiver_findings('resource "azurerm_monitor_metric_alert" "a" {\n}\n')
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("no azurerm_monitor_action_group", findings[0])

    def test_an_action_group_with_no_receiver_is_a_finding(self):
        module = 'resource "azurerm_monitor_action_group" "alerts" {\n  short_name = "x"\n}\n'
        findings = receiver_findings(module)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("delivers to nobody", findings[0])

    def test_a_hardcoded_receiver_address_is_a_finding(self):
        module = (
            'resource "azurerm_monitor_action_group" "alerts" {\n'
            "  email_receiver {\n"
            '    name          = "primary"\n'
            '    email_address = "ops@example.com"\n'
            "  }\n}\n"
        )
        findings = receiver_findings(module)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("never hardcodes a value at a call site", findings[0])

    def test_a_receiver_reading_an_undeclared_variable_is_a_finding(self):
        module = (
            'resource "azurerm_monitor_action_group" "alerts" {\n'
            "  email_receiver {\n    email_address = var.who_to_tell\n  }\n}\n"
        )
        findings = receiver_findings(module)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("which the module does not declare", findings[0])

    def test_a_dynamic_receiver_not_reading_the_address_variable_is_a_finding(self):
        module = (
            'variable "alert_notification_email" {\n  type = string\n  default = ""\n}\n'
            'resource "azurerm_monitor_action_group" "alerts" {\n'
            '  dynamic "email_receiver" {\n'
            "    for_each = var.extra_receivers\n"
            "    content {\n      email_address = email_receiver.value\n    }\n"
            "  }\n}\n"
        )
        findings = receiver_findings(module)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("does not read var.alert_notification_email", findings[0])

    def test_the_real_receiver_shape_passes(self):
        module = (
            'variable "alert_notification_email" {\n  type = string\n  default = ""\n}\n'
            'resource "azurerm_monitor_action_group" "alerts" {\n'
            "  count = var.enable_alerts ? 1 : 0\n"
            '  dynamic "email_receiver" {\n'
            '    for_each = var.alert_notification_email != "" ? [var.alert_notification_email] : []\n'
            "    content {\n"
            '      name          = "primary"\n'
            "      email_address = email_receiver.value\n"
            "    }\n  }\n}\n"
        )
        self.assertEqual(receiver_findings(module), [])

    # ─── metrics ─────────────────────────────────────────────────────────────

    def test_a_mistyped_metric_name_is_a_finding(self):
        module = (
            'resource "azurerm_monitor_metric_alert" "postgres_cpu" {\n'
            "  criteria {\n"
            '    metric_namespace = "Microsoft.DBforPostgreSQL/flexibleServers"\n'
            '    metric_name      = "cpu_percentage"\n'
            '    aggregation      = "Average"\n'
            '    operator         = "GreaterThan"\n'
            "  }\n}\n"
        )
        findings = metric_findings(module)
        self.assertTrue(any("cpu_percentage" in f for f in findings), findings)

    def test_an_unpinned_alert_is_a_finding(self):
        module = (
            'resource "azurerm_monitor_metric_alert" "something_new" {\n'
            "  criteria {\n"
            '    metric_namespace = "Microsoft.App/containerapps"\n'
            '    metric_name      = "Requests"\n'
            '    aggregation      = "Total"\n'
            '    operator         = "GreaterThan"\n'
            "  }\n}\n"
        )
        findings = metric_findings(module)
        self.assertTrue(any("does not pin" in f for f in findings), findings)

    def test_a_deleted_alert_is_a_finding(self):
        findings = metric_findings("")
        self.assertEqual(len(findings), len(PINNED_METRICS), findings)
        self.assertTrue(all("no longer declared" in f for f in findings))

    # ─── deploy-time wiring ──────────────────────────────────────────────────

    def test_a_workflow_count_mismatch_is_a_finding(self):
        # 210 holds two workload plan steps; requiring one more than exists
        # must fail, which is what catches a path that was never wired.
        findings = workflow_findings("210-deploy.yml", 3)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("expected at least 3", findings[0])

    def test_a_missing_workflow_is_a_finding(self):
        findings = workflow_findings("no-such-workflow.yml", 1)
        self.assertEqual(findings, ["no-such-workflow.yml: missing"])

    # ─── step-anchored parsing: the ways past the counting version ──────────

    def test_the_wiring_in_the_platform_step_does_not_satisfy_the_workload_step(self):
        # The defect the counting version could not see: the three lines are
        # all present in the file, in the right number, in the wrong step.
        findings = workflow_text_findings("x.yml", WIRED_PLATFORM_ONLY, 1)
        self.assertEqual(len(findings), 3, findings)
        self.assertTrue(
            all("Terraform plan (workload)" in f for f in findings), findings
        )
        # The platform step satisfies every substring the old version counted.
        for needle, _ in WIRING_CHECKS:
            self.assertIn(needle, WIRED_PLATFORM_ONLY)

    def test_a_commented_out_line_does_not_satisfy_a_check(self):
        findings = workflow_text_findings("x.yml", WIRED_BUT_COMMENTED, 1)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("does not pass alarm_notification_email", findings[0])

    def test_a_plan_step_inheriting_a_workload_job_default_is_still_checked(self):
        findings = workflow_text_findings("x.yml", WIRED_BY_JOB_DEFAULT, 1)
        self.assertEqual(findings, [], findings)
        self.assertEqual(len(workload_plan_steps(WIRED_BY_JOB_DEFAULT)), 1)

    def test_a_plan_step_inheriting_a_platform_job_default_is_not_counted(self):
        self.assertEqual(workload_plan_steps(PLATFORM_BY_JOB_DEFAULT), [])

    def test_the_real_workflows_are_the_ones_the_table_names(self):
        # The parser finding nothing would make every check above vacuous, so
        # assert the discovered count directly against the table.
        for name, expected in sorted(WORKLOAD_PLAN_PATHS.items()):
            with self.subTest(workflow=name):
                text = (WORKFLOWS / name).read_text(encoding="utf-8")
                self.assertEqual(len(workload_plan_steps(text)), expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)
