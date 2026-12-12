"""Offline guard: the database tier's egress must stay closed, and every
private endpoint must keep a named consumer.

Issue #78, mirroring the sibling appliance's AWS ARCH-07 and ARCH-09
(`scripts/ci/test_database_tier_network.py` there). The two techniques are
taken from that guard unchanged: resolve a value that arrives through a
variable to that variable's declared default, and report what cannot be
resolved offline instead of passing it silently. Everything else is rewritten
for Azure's shapes, because the finding does not transfer.

WHY IT DOES NOT TRANSFER. The AWS fix was to delete the database security
group's egress rule, because an AWS security group with no egress rule allows
nothing and a managed `aws_db_instance` is not a client of anything. Neither
half holds here:

  * An Azure NSG carries a default `AllowInternetOutBound` rule at priority
    65001, so a subnet with no outbound rule has an OPEN path. The absence of a
    rule is the defect, not the fix.
    https://learn.microsoft.com/azure/virtual-network/network-security-groups-overview
  * Azure Database for PostgreSQL flexible server with virtual network
    integration IS a client of two outbound paths. Microsoft: "High
    availability and other features [...] require the ability to send and
    receive traffic to destination port 5432 within the [...] subnet where [it]
    is deployed and to Azure Storage for log archival. If you create NSGs to
    deny traffic flow to or from your [server] within the subnet where it's
    deployed, make sure to allow traffic to destination port 5432 within the
    subnet, and also to Storage, by using the service tag Storage as a
    destination. [...] The required destination TCP port for Storage is 443."
    https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-networking-private
    (both read 2026-12-12)

So this guard pins a deny AND two allows. Deleting an allow is as much a
finding as deleting the deny: it breaks write-ahead-log archival or a
high-availability failover, and the next person to meet that breakage is
likely to "fix" it by widening the deny.

WHAT THIS GUARD ASSERTS, in each platform root:

1. ASSOCIATION. The database NSG is associated with the database subnet. A
   rule on an NSG nothing is attached to filters nothing.
2. NO OPEN EGRESS. No Allow rule on that NSG sends outbound traffic to
   `Internet`, `*`, `0.0.0.0/0`, `::/0`, `AzureCloud` or any regional form of
   it, or to the `0.0.0.0/1` + `128.0.0.0/1` split that covers the same space
   in two halves, including a destination that arrives through a variable whose
   declared default is one of those.
3. THE DENY EXISTS. An outbound Deny rule covers `Internet` for the whole
   database subnet, at a priority below Azure's 65001 default.
4. THE TWO DOCUMENTED ALLOWS EXIST, with the exact protocol, port and
   destination the page above states, and at priorities that beat the deny.
5. THE RETURN PATH IS OPEN. An inbound Allow carries 5432 from the database
   subnet to itself, above the inbound deny that covers VirtualNetwork. An NSG
   filters each direction separately, and Microsoft's wording is "send AND
   receive"; the outbound allow alone leaves a zone-redundant standby unable to
   receive from its primary. Checks 2-4 cannot see this, because they filter to
   the Outbound direction before their first assertion.
6. THE DELEGATED SUBNET DECLARES `Microsoft.Storage` in `service_endpoints`.
   The PostgreSQL service configures it on the delegated subnet itself; leaving
   it out of the configuration makes every plan want to remove it, and
   Microsoft warns that removing it "may disrupt connectivity".
   https://learn.microsoft.com/azure/virtual-network/virtual-network-service-endpoints-overview
   (read 2026-12-12)
7. NO FORCED TUNNEL. No route table is associated with the database subnet.
   Microsoft documents a catch-all 0.0.0.0/0 route to a network virtual
   appliance on this subnet as unsupported and able to break high availability.
8. NO ENDPOINT INGRESS FROM THE DATABASE TIER. No NSG rule admits the database
   subnet into the private-endpoint subnet; the database is not a caller of
   those endpoints, and the AWS finding's third item was exactly such a rule
   admitting a caller that cannot exist.

And, across the security module:

9. THE PRIVATE ENDPOINT SET IS PINNED, each entry with the consumer that
   justifies it. Adding or removing an endpoint fails the build until the table
   below is updated with the consumer, which is the ARCH-09 question. A private
   endpoint with no consumer is billed every hour here, so this is a cost
   finding as well as a clarity one.

WHAT IT DOES NOT PROVE:

  * Nothing about a live subscription. No plan, no apply, no Azure call. It
    cannot show what the applied NSG looks like, whether an effective security
    rule from Azure Virtual Network Manager overrides it, or whether the
    documented storage path is actually in use.
  * Nothing about whether the applied subnet actually carries the service
    endpoint. Check 6 reads the configuration, not the subnet.
  * It reads literal HCL as text. Any destination, priority or gate outside the
    small grammar below is reported as CANNOT RESOLVE OFFLINE and FAILS by that
    name. It is never treated as "fine" and never passes silently.

Python standard library only; no Terraform, no cloud, no init.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
SECURITY = TERRAFORM_DIR / "modules" / "security"
PLATFORM_ROOTS = (
    TERRAFORM_DIR / "environments" / "dev" / "platform",
    TERRAFORM_DIR / "environments" / "prod" / "platform",
)

NSG_TYPE = "azurerm_network_security_group"
RULE_TYPE = "azurerm_network_security_rule"
NSG_ASSOCIATION_TYPE = "azurerm_subnet_network_security_group_association"
ROUTE_ASSOCIATION_TYPE = "azurerm_subnet_route_table_association"
SUBNET_TYPE = "azurerm_subnet"
PRIVATE_ENDPOINT_TYPE = "azurerm_private_endpoint"

DATABASE_SUBNET = "database"
PRIVATE_ENDPOINT_SUBNET = "private_endpoints"
DATABASE_NSG = "database"

# Azure's own default outbound rules. A custom rule only takes effect below
# these numbers.
AZURE_DEFAULT_ALLOW_INTERNET_OUTBOUND_PRIORITY = 65001

# Every destination that reaches the public internet, in the forms this
# repository could write. The two halves of the split cover 0.0.0.0/0 between
# them, which is how an open rule hides from a scan for the whole range.
OPEN_DESTINATIONS = {"internet", "*", "0.0.0.0/0", "::/0", "any", "azurecloud"}
# AzureCloud, and every regional form of it (AzureCloud.eastus2), is the whole
# public IP range of Azure. It is not the internet, and it is not a narrow
# destination either: an Allow to it from this subnet would reach every public
# Azure endpoint in the region, which is the open path written as a service
# tag. Matched by prefix because the regional names cannot be enumerated.
OPEN_DESTINATION_PREFIXES = ("azurecloud.",)
SPLIT_HALVES = {"0.0.0.0/1", "128.0.0.0/1"}

# The two paths Microsoft documents, pinned so that deleting one fails here.
# (protocol, destination port, destination) -> why it has to stay.
REQUIRED_EGRESS_ALLOWS = {
    ("Tcp", "5432", f"subnet:{DATABASE_SUBNET}"): (
        "high availability and replication need port 5432 within the delegated "
        "subnet"
    ),
    ("Tcp", "443", "Storage"): (
        "write-ahead-log archival goes to Azure Storage over 443, by the Storage "
        "service tag"
    ),
}

# Replication and high availability are a two-way path, and an NSG filters each
# direction separately. The subnet's inbound side therefore needs the same
# 5432 allow as its outbound side, above any deny that covers VirtualNetwork -
# which the database NSG has, at priority 400. Microsoft's wording is "send and
# receive traffic to destination port 5432 within the Azure virtual network
# subnet", and `receive` is this table.
# (protocol, destination port, source) -> why it has to stay.
REQUIRED_INGRESS_ALLOWS = {
    ("Tcp", "5432", f"subnet:{DATABASE_SUBNET}"): (
        "a zone-redundant server's standby receives replication on 5432 from the "
        "primary in the same delegated subnet"
    ),
}

# The service endpoint the delegated subnet needs for write-ahead-log archival.
# The platform service configures Microsoft.Storage on the delegated subnet
# itself; declaring it keeps Terraform from reading the service's own change as
# drift and removing it, which Microsoft warns "may disrupt connectivity".
REQUIRED_SUBNET_SERVICE_ENDPOINTS = {"Microsoft.Storage"}

# The private endpoints this appliance is meant to have, each with the consumer
# inside the virtual network that uses it. This is the ARCH-09 answer; it is a
# table rather than prose so that adding an endpoint without naming a consumer
# fails the build.
PINNED_PRIVATE_ENDPOINTS = {
    "storage_blob": (
        "blob",
        "both container apps: cna-web uploads deliverables and cna-api reads and "
        "writes raw artifacts, as Storage Blob Data Contributor",
    ),
    "keyvault": (
        "vault",
        "the container apps environment resolves every Key Vault secret reference "
        "(database-url, nextauth-secret, entra-client-secret, "
        "credential-encryption-key, api-token) through the user-assigned identity",
    ),
    "foundry": (
        "account",
        "cna-web and cna-api call the Foundry account for inference in saas mode; "
        "the endpoint is gated on foundry_account_id, which is null in byo-api, so "
        "it is not created when there is no consumer",
    ),
}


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
SECURITY_RULE_HEADER = r"(?m)^[ \t]*security_rule[ \t]*\{"
SERVICE_CONNECTION_HEADER = r"(?m)^[ \t]*private_service_connection[ \t]*\{"


def collapse(expression):
    text = re.sub(r"\s+", " ", expression).strip()
    return text.rstrip(",").strip()


def attribute_expression(body, attribute):
    mask = code_mask(body)
    for match in re.finditer(rf"(?m)^[ \t]*{re.escape(attribute)}[ \t]*=[ \t]*", body):
        if not mask[match.start()]:
            continue
        start = match.end()
        if start < len(body) and body[start] in "[{":
            closer = {"[": "]", "{": "}"}[body[start]]
            end = _matching_brace(body, mask, start, body[start], closer)
            if end is None:
                raise CannotResolve(f"`{attribute}` has an unbalanced {body[start]}")
            return collapse(body[start : end + 1])
        return collapse(body[start:].split("\n", 1)[0])
    return None


def documents(directory):
    return "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted(directory.glob("*.tf"))
        if ".terraform" not in path.parts
    )


def resources(text, wanted_types=None):
    found = []
    for match, body in blocks(text, RESOURCE_HEADER):
        kind = match.group("type")
        if wanted_types is None or kind in wanted_types:
            found.append((kind, match.group("name"), body))
    return found


def variable_defaults(text):
    table = {}
    for match, body in blocks(text, VARIABLE_HEADER):
        default = attribute_expression(body, "default")
        table[match.group("name")] = (default is not None, default)
    return table


# ─── Resolving a rule's fields ───────────────────────────────────────────────

QUOTED = re.compile(r'^"(?:[^"\\]|\\.)*"$')
NUMBER = re.compile(r"^-?\d+$")
VAR_REFERENCE = re.compile(r"^var\.([A-Za-z_][A-Za-z0-9_-]*)$")
SUBNET_PREFIX = re.compile(
    rf"^{SUBNET_TYPE}\.(?P<name>[A-Za-z_][A-Za-z0-9_-]*)\.address_prefixes\[\d+\]$"
)
SUBNET_ID = re.compile(
    rf"^{SUBNET_TYPE}\.(?P<name>[A-Za-z_][A-Za-z0-9_-]*)\.id$"
)
NSG_ID = re.compile(rf"^{NSG_TYPE}\.(?P<name>[A-Za-z_][A-Za-z0-9_-]*)\.id$")
NSG_NAME = re.compile(rf"^{NSG_TYPE}\.(?P<name>[A-Za-z_][A-Za-z0-9_-]*)\.name$")


def address(expression, variables):
    """Resolve an NSG address field to a literal, a `subnet:<name>` token, or
    raise. A value arriving through a variable resolves to that variable's
    declared default, which is how an open default is caught."""
    if expression is None:
        raise CannotResolve("the field is absent")
    expression = expression.strip()
    if QUOTED.match(expression):
        return expression[1:-1]
    match = SUBNET_PREFIX.match(expression)
    if match:
        return f"subnet:{match.group('name')}"
    match = VAR_REFERENCE.match(expression)
    if match:
        has_default, default = variables.get(match.group(1), (False, None))
        if not has_default:
            raise CannotResolve(
                f"var.{match.group(1)} has no default, so its value is decided at "
                "plan time and cannot be judged here"
            )
        if default is not None and default.startswith("["):
            inner = default[1:-1].strip().rstrip(",").strip()
            if QUOTED.match(inner):
                return inner[1:-1]
        if default is not None and QUOTED.match(default):
            return default[1:-1]
        raise CannotResolve(
            f"var.{match.group(1)} defaults to `{default}`, which this guard "
            "cannot read as an address"
        )
    raise CannotResolve(f"outside this guard's grammar: {expression}")


def literal(expression, field):
    if expression is None:
        raise CannotResolve(f"`{field}` is absent")
    expression = expression.strip()
    if QUOTED.match(expression):
        return expression[1:-1]
    if NUMBER.match(expression):
        return expression
    raise CannotResolve(f"`{field}` is `{expression}`, not a literal")


def named_reference(expression, pattern, field):
    if expression is None:
        raise CannotResolve(f"`{field}` is absent")
    match = pattern.match(expression.strip())
    if not match:
        raise CannotResolve(
            f"`{field}` is `{expression}`, which this guard cannot tie to a "
            "declared resource"
        )
    return match.group("name")


# ─── Rule collection ─────────────────────────────────────────────────────────


class Rule:
    def __init__(self, label, body, variables):
        self.label = label
        self.name = literal(attribute_expression(body, "name"), "name")
        self.priority = int(literal(attribute_expression(body, "priority"), "priority"))
        self.direction = literal(attribute_expression(body, "direction"), "direction")
        self.access = literal(attribute_expression(body, "access"), "access")
        self.protocol = literal(attribute_expression(body, "protocol"), "protocol")
        self.destination_port = literal(
            attribute_expression(body, "destination_port_range"),
            "destination_port_range",
        )
        self.source = address(
            attribute_expression(body, "source_address_prefix"), variables
        )
        self.destination = address(
            attribute_expression(body, "destination_address_prefix"), variables
        )

    def __repr__(self):
        return (
            f"{self.label}({self.name}, {self.priority}, {self.direction}, "
            f"{self.access}, {self.protocol}, {self.destination_port}, "
            f"{self.source} -> {self.destination})"
        )


def rules_for_nsg(text, nsg_name, variables):
    """(rules, findings). Standalone azurerm_network_security_rule resources
    naming this NSG, plus inline security_rule blocks in the NSG itself."""
    rules, findings = [], []
    for _, name, body in resources(text, {RULE_TYPE}):
        label = f"{RULE_TYPE}.{name}"
        try:
            owner = named_reference(
                attribute_expression(body, "network_security_group_name"),
                NSG_NAME,
                "network_security_group_name",
            )
        except CannotResolve as error:
            findings.append(f"{label}: CANNOT RESOLVE OFFLINE — {error}")
            continue
        if owner != nsg_name:
            continue
        try:
            rules.append(Rule(label, body, variables))
        except CannotResolve as error:
            findings.append(f"{label}: CANNOT RESOLVE OFFLINE — {error}")
    for _, name, body in resources(text, {NSG_TYPE}):
        if name != nsg_name:
            continue
        for index, (_, inline) in enumerate(blocks(body, SECURITY_RULE_HEADER)):
            label = f"{NSG_TYPE}.{name}.security_rule[{index}]"
            try:
                rules.append(Rule(label, inline, variables))
            except CannotResolve as error:
                findings.append(f"{label}: CANNOT RESOLVE OFFLINE — {error}")
    return rules, findings


def _is_open(destination):
    value = destination.strip().lower()
    return value in OPEN_DESTINATIONS or value.startswith(OPEN_DESTINATION_PREFIXES)


def _covers_the_database_subnet(source):
    """Does an inbound rule with this source apply to intra-subnet traffic?"""
    value = source.strip().lower()
    return value in {"virtualnetwork", "*", "any", f"subnet:{DATABASE_SUBNET}"}


# ─── The checks ──────────────────────────────────────────────────────────────


def association_findings(text):
    findings = []
    attached = set()
    for _, name, body in resources(text, {NSG_ASSOCIATION_TYPE}):
        label = f"{NSG_ASSOCIATION_TYPE}.{name}"
        try:
            subnet = named_reference(
                attribute_expression(body, "subnet_id"), SUBNET_ID, "subnet_id"
            )
            nsg = named_reference(
                attribute_expression(body, "network_security_group_id"),
                NSG_ID,
                "network_security_group_id",
            )
        except CannotResolve as error:
            findings.append(f"{label}: CANNOT RESOLVE OFFLINE — {error}")
            continue
        attached.add((subnet, nsg))
    if (DATABASE_SUBNET, DATABASE_NSG) not in attached:
        findings.append(
            f"no {NSG_ASSOCIATION_TYPE} attaches {NSG_TYPE}.{DATABASE_NSG} to "
            f"{SUBNET_TYPE}.{DATABASE_SUBNET}; rules on an unattached NSG filter "
            "nothing"
        )
    return findings


def egress_findings(rules):
    """No Allow reaches the internet, the deny exists, the two allows exist, and
    the priorities put the allows first."""
    findings = []
    outbound = [rule for rule in rules if rule.direction == "Outbound"]

    allows = [rule for rule in outbound if rule.access == "Allow"]
    open_allows = [rule for rule in allows if _is_open(rule.destination)]
    for rule in open_allows:
        findings.append(
            f"{rule.label}: outbound Allow to `{rule.destination}` opens the "
            "database tier to the internet"
        )
    halves = {
        rule.destination.strip().lower()
        for rule in allows
        if rule.destination.strip().lower() in SPLIT_HALVES
    }
    if halves == SPLIT_HALVES:
        findings.append(
            "two outbound Allow rules cover 0.0.0.0/1 and 128.0.0.0/1, which "
            "between them are the whole internet written as two halves"
        )

    denies = [
        rule
        for rule in outbound
        if rule.access == "Deny"
        and _is_open(rule.destination)
        and rule.source == f"subnet:{DATABASE_SUBNET}"
        and rule.priority < AZURE_DEFAULT_ALLOW_INTERNET_OUTBOUND_PRIORITY
    ]
    if not denies:
        findings.append(
            "no outbound Deny rule covers the internet for the whole database "
            f"subnet below priority {AZURE_DEFAULT_ALLOW_INTERNET_OUTBOUND_PRIORITY}. "
            "An Azure NSG allows internet egress by default, so the absence of "
            "this rule is an open path, not a closed one"
        )
        deny_priority = None
    else:
        deny_priority = min(rule.priority for rule in denies)

    present = {}
    for rule in allows:
        present[(rule.protocol, rule.destination_port, rule.destination)] = rule
    for key, reason in REQUIRED_EGRESS_ALLOWS.items():
        rule = present.get(key)
        if rule is None:
            findings.append(
                f"no outbound Allow for {key[0]}/{key[1]} to `{key[2]}`: {reason}. "
                "Microsoft documents this path, so removing it breaks the server "
                "rather than hardening it"
            )
            continue
        if rule.source != f"subnet:{DATABASE_SUBNET}":
            findings.append(
                f"{rule.label}: source is `{rule.source}`, not the database subnet"
            )
        if deny_priority is not None and rule.priority >= deny_priority:
            findings.append(
                f"{rule.label}: priority {rule.priority} is not above the deny at "
                f"{deny_priority} (lower number wins in an NSG), so the deny "
                "swallows a path Microsoft documents as required"
            )
    return findings


def ingress_findings(rules):
    """The direction `egress_findings` cannot see.

    It filters to Outbound before its first assertion, so a deny that blocks
    the subnet's own replication traffic on the way IN is invisible to it. That
    is a real defect shape here: the database NSG denies VirtualNetwork inbound
    at 400, and without an allow above it a zone-redundant server's standby
    never receives from its primary.
    """
    findings = []
    inbound = [rule for rule in rules if rule.direction == "Inbound"]
    allows = [rule for rule in inbound if rule.access == "Allow"]

    denies = [
        rule
        for rule in inbound
        if rule.access == "Deny" and _covers_the_database_subnet(rule.source)
    ]
    deny_priority = min((rule.priority for rule in denies), default=None)

    present = {}
    for rule in allows:
        present[(rule.protocol, rule.destination_port, rule.source)] = rule
    for key, reason in REQUIRED_INGRESS_ALLOWS.items():
        rule = present.get(key)
        if rule is None:
            findings.append(
                f"no inbound Allow for {key[0]}/{key[1]} from `{key[2]}`: {reason}. "
                "An NSG filters each direction on its own, so an outbound allow "
                "does not open the return path"
            )
            continue
        if rule.destination != f"subnet:{DATABASE_SUBNET}":
            findings.append(
                f"{rule.label}: destination is `{rule.destination}`, not the "
                "database subnet"
            )
        if deny_priority is not None and rule.priority >= deny_priority:
            findings.append(
                f"{rule.label}: priority {rule.priority} is not above the inbound "
                f"deny at {deny_priority} (lower number wins in an NSG), so the "
                "deny swallows the replication path"
            )
    return findings


LIST_ENTRY = re.compile(r'"([^"]*)"')


def subnet_service_endpoint_findings(text):
    """The delegated subnet declares the service endpoints it depends on."""
    findings = []
    seen = False
    for _, name, body in resources(text, {SUBNET_TYPE}):
        if name != DATABASE_SUBNET:
            continue
        seen = True
        expression = attribute_expression(body, "service_endpoints")
        declared = set(LIST_ENTRY.findall(expression or ""))
        missing = REQUIRED_SUBNET_SERVICE_ENDPOINTS - declared
        if missing:
            findings.append(
                f"{SUBNET_TYPE}.{name}: service_endpoints is "
                f"{sorted(declared) or 'absent'}, missing {sorted(missing)}. The "
                "PostgreSQL service configures Microsoft.Storage on its delegated "
                "subnet itself; leaving it out of the configuration makes every "
                "plan want to remove it, and Microsoft documents removing it as "
                "able to disrupt connectivity"
            )
    if not seen:
        findings.append(f"no {SUBNET_TYPE}.{DATABASE_SUBNET} found to check")
    return findings


def route_table_findings(text):
    findings = []
    for _, name, body in resources(text, {ROUTE_ASSOCIATION_TYPE}):
        label = f"{ROUTE_ASSOCIATION_TYPE}.{name}"
        try:
            subnet = named_reference(
                attribute_expression(body, "subnet_id"), SUBNET_ID, "subnet_id"
            )
        except CannotResolve as error:
            findings.append(f"{label}: CANNOT RESOLVE OFFLINE — {error}")
            continue
        if subnet == DATABASE_SUBNET:
            findings.append(
                f"{label}: a route table is associated with the database subnet. "
                "Microsoft documents routing this subnet's traffic through a "
                "network virtual appliance with a catch-all route as unsupported, "
                "and able to break high availability"
            )
    return findings


def endpoint_ingress_findings(text, variables):
    """The AWS finding's third item: a rule admitting a caller that cannot
    exist. The database tier never calls a private endpoint."""
    findings = []
    rules, resolve_findings = rules_for_nsg(text, PRIVATE_ENDPOINT_SUBNET, variables)
    findings.extend(resolve_findings)
    for rule in rules:
        if (
            rule.direction == "Inbound"
            and rule.access == "Allow"
            and rule.source == f"subnet:{DATABASE_SUBNET}"
        ):
            findings.append(
                f"{rule.label}: the private-endpoint NSG admits the database "
                "subnet. The database is not a client of those endpoints, so this "
                "rule admits a caller that cannot exist"
            )
    return findings


def private_endpoint_findings(module_text):
    findings = []
    declared = {}
    for _, name, body in resources(module_text, {PRIVATE_ENDPOINT_TYPE}):
        label = f"{PRIVATE_ENDPOINT_TYPE}.{name}"
        connections = list(blocks(body, SERVICE_CONNECTION_HEADER))
        if not connections:
            findings.append(f"{label}: no private_service_connection")
            continue
        try:
            names = attribute_expression(connections[0][1], "subresource_names")
        except CannotResolve as error:
            findings.append(f"{label}: CANNOT RESOLVE OFFLINE — {error}")
            continue
        if names is None:
            findings.append(f"{label}: no subresource_names")
            continue
        found = re.findall(r'"([^"]+)"', names)
        if len(found) != 1:
            findings.append(
                f"{label}: subresource_names is `{names}`; this guard pins exactly "
                "one subresource per endpoint"
            )
            continue
        declared[name] = found[0]
    for name, subresource in sorted(declared.items()):
        if name not in PINNED_PRIVATE_ENDPOINTS:
            findings.append(
                f"{PRIVATE_ENDPOINT_TYPE}.{name} is declared but not pinned. A "
                "private endpoint is billed per hour whether or not anything calls "
                "it: name the resource inside the virtual network that uses it and "
                "add it to PINNED_PRIVATE_ENDPOINTS, or delete it"
            )
            continue
        expected, _ = PINNED_PRIVATE_ENDPOINTS[name]
        if subresource != expected:
            findings.append(
                f"{PRIVATE_ENDPOINT_TYPE}.{name}: subresource `{subresource}`, "
                f"pinned as `{expected}`"
            )
    for name in sorted(PINNED_PRIVATE_ENDPOINTS):
        if name not in declared:
            findings.append(
                f"{PRIVATE_ENDPOINT_TYPE}.{name} is pinned with a consumer but no "
                "longer declared; remove it from PINNED_PRIVATE_ENDPOINTS in the "
                "same commit that removes the endpoint"
            )
    return findings


# ─── Tests over the real tree ────────────────────────────────────────────────


class RepositoryTests(unittest.TestCase):
    def _root(self, directory):
        text = documents(directory)
        return text, variable_defaults(text)

    def test_the_database_nsg_is_attached_to_the_database_subnet(self):
        for directory in PLATFORM_ROOTS:
            with self.subTest(root=directory.parent.name):
                findings = association_findings(documents(directory))
                self.assertEqual(findings, [], "\n".join(findings))

    def test_the_database_tier_has_no_open_egress(self):
        for directory in PLATFORM_ROOTS:
            with self.subTest(root=directory.parent.name):
                text, variables = self._root(directory)
                rules, findings = rules_for_nsg(text, DATABASE_NSG, variables)
                self.assertTrue(rules, "no rules found for the database NSG")
                findings = findings + egress_findings(rules)
                self.assertEqual(findings, [], "\n".join(findings))

    def test_the_database_tier_can_receive_its_own_replication(self):
        for directory in PLATFORM_ROOTS:
            with self.subTest(root=directory.parent.name):
                text, variables = self._root(directory)
                rules, findings = rules_for_nsg(text, DATABASE_NSG, variables)
                self.assertTrue(rules, "no rules found for the database NSG")
                findings = findings + ingress_findings(rules)
                self.assertEqual(findings, [], "\n".join(findings))

    def test_the_database_subnet_declares_its_service_endpoints(self):
        for directory in PLATFORM_ROOTS:
            with self.subTest(root=directory.parent.name):
                findings = subnet_service_endpoint_findings(documents(directory))
                self.assertEqual(findings, [], "\n".join(findings))

    def test_no_route_table_is_associated_with_the_database_subnet(self):
        for directory in PLATFORM_ROOTS:
            with self.subTest(root=directory.parent.name):
                findings = route_table_findings(documents(directory))
                self.assertEqual(findings, [], "\n".join(findings))

    def test_no_private_endpoint_rule_admits_the_database_tier(self):
        for directory in PLATFORM_ROOTS:
            with self.subTest(root=directory.parent.name):
                text, variables = self._root(directory)
                findings = endpoint_ingress_findings(text, variables)
                self.assertEqual(findings, [], "\n".join(findings))

    def test_the_private_endpoint_set_matches_the_pinned_consumers(self):
        findings = private_endpoint_findings(documents(SECURITY))
        self.assertEqual(findings, [], "\n".join(findings))

    def test_both_platform_roots_declare_the_same_database_rules(self):
        # The two roots are byte-identical in main.tf today; this states the
        # part that matters so a future divergence is a named failure rather
        # than a surprise.
        signatures = []
        for directory in PLATFORM_ROOTS:
            text, variables = self._root(directory)
            rules, findings = rules_for_nsg(text, DATABASE_NSG, variables)
            self.assertEqual(findings, [], "\n".join(findings))
            signatures.append(
                sorted(
                    (
                        rule.name,
                        rule.priority,
                        rule.direction,
                        rule.access,
                        rule.protocol,
                        rule.destination_port,
                        rule.source,
                        rule.destination,
                    )
                    for rule in rules
                )
            )
        self.assertEqual(signatures[0], signatures[1])


# ─── Negative self-tests ─────────────────────────────────────────────────────

SUBNETS = (
    'resource "azurerm_subnet" "database" {\n  name = "db"\n}\n'
    'resource "azurerm_subnet" "private_endpoints" {\n  name = "pe"\n}\n'
    'resource "azurerm_network_security_group" "database" {\n  name = "nsg-db"\n}\n'
)


def rule_text(name, **fields):
    defaults = {
        "name": f'"{name}"',
        "priority": "100",
        "direction": '"Outbound"',
        "access": '"Allow"',
        "protocol": '"Tcp"',
        "source_port_range": '"*"',
        "destination_port_range": '"443"',
        "source_address_prefix": "azurerm_subnet.database.address_prefixes[0]",
        "destination_address_prefix": '"Storage"',
        "network_security_group_name": "azurerm_network_security_group.database.name",
    }
    defaults.update(fields)
    body = "".join(f"  {key} = {value}\n" for key, value in defaults.items())
    return f'resource "azurerm_network_security_rule" "{name}" {{\n{body}}}\n'


GOOD_RULES = (
    rule_text(
        "db_5432",
        priority="100",
        destination_port_range='"5432"',
        destination_address_prefix="azurerm_subnet.database.address_prefixes[0]",
    )
    + rule_text("db_storage", priority="110")
    + rule_text(
        "db_deny",
        priority="400",
        access='"Deny"',
        protocol='"*"',
        destination_port_range='"*"',
        destination_address_prefix='"Internet"',
    )
)


INBOUND_DENY = rule_text(
    "db_deny_vnet_in",
    priority="400",
    direction='"Inbound"',
    access='"Deny"',
    protocol='"*"',
    destination_port_range='"*"',
    source_address_prefix='"VirtualNetwork"',
    destination_address_prefix="azurerm_subnet.database.address_prefixes[0]",
)

GOOD_INBOUND_RULES = (
    rule_text(
        "db_in_5432",
        priority="110",
        direction='"Inbound"',
        destination_port_range='"5432"',
        destination_address_prefix="azurerm_subnet.database.address_prefixes[0]",
    )
    + INBOUND_DENY
)


class GuardCatchesTheDefectTests(unittest.TestCase):
    def _egress(self, text, variables=None):
        rules, findings = rules_for_nsg(text, DATABASE_NSG, variables or {})
        return findings + egress_findings(rules)

    def test_the_fixed_shape_passes(self):
        self.assertEqual(self._egress(SUBNETS + GOOD_RULES), [])

    def test_catches_the_tier_with_no_deny_at_all(self):
        # The pre-fix state: two allows and nothing closing the rest, which an
        # Azure NSG leaves open at 65001.
        text = SUBNETS + rule_text(
            "db_5432",
            destination_port_range='"5432"',
            destination_address_prefix="azurerm_subnet.database.address_prefixes[0]",
        ) + rule_text("db_storage", priority="110")
        findings = self._egress(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("allows internet egress by default", findings[0])

    # ─── inbound direction ───────────────────────────────────────────────────

    def _ingress(self, text, variables=None):
        rules, findings = rules_for_nsg(text, DATABASE_NSG, variables or {})
        return findings + ingress_findings(rules)

    def test_the_fixed_inbound_shape_passes(self):
        self.assertEqual(self._ingress(SUBNETS + GOOD_INBOUND_RULES), [])

    def test_catches_the_missing_inbound_replication_allow(self):
        # The state this repository was in before the review: outbound 5432 was
        # allowed, inbound was denied at 400 by the VirtualNetwork rule, and
        # egress_findings could not see it because it filters to Outbound.
        text = SUBNETS + GOOD_RULES + INBOUND_DENY
        self.assertEqual(self._egress(text), [], "the egress check cannot see it")
        findings = self._ingress(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("does not open the return path", findings[0])

    def test_catches_an_inbound_allow_the_deny_outranks(self):
        text = (
            SUBNETS
            + rule_text(
                "db_in_5432",
                priority="500",
                direction='"Inbound"',
                destination_port_range='"5432"',
                destination_address_prefix="azurerm_subnet.database.address_prefixes[0]",
            )
            + INBOUND_DENY
        )
        findings = self._ingress(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("swallows the replication path", findings[0])

    # ─── the AzureCloud service tag ─────────────────────────────────────────

    def test_catches_an_allow_to_the_azure_cloud_service_tag(self):
        text = SUBNETS + GOOD_RULES + rule_text(
            "db_azurecloud",
            priority="120",
            protocol='"*"',
            destination_port_range='"*"',
            destination_address_prefix='"AzureCloud"',
        )
        findings = self._egress(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("opens the database tier", findings[0])

    def test_catches_an_allow_to_a_regional_azure_cloud_service_tag(self):
        text = SUBNETS + GOOD_RULES + rule_text(
            "db_azurecloud_region",
            priority="120",
            protocol='"*"',
            destination_port_range='"*"',
            destination_address_prefix='"AzureCloud.eastus2"',
        )
        findings = self._egress(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("AzureCloud.eastus2", findings[0])

    # ─── the delegated subnet's service endpoints ───────────────────────────

    def test_the_declared_service_endpoint_passes(self):
        text = (
            'resource "azurerm_subnet" "database" {\n'
            '  name              = "db"\n'
            '  service_endpoints = ["Microsoft.Storage"]\n}\n'
        )
        self.assertEqual(subnet_service_endpoint_findings(text), [])

    def test_catches_the_removed_service_endpoint(self):
        findings = subnet_service_endpoint_findings(
            'resource "azurerm_subnet" "database" {\n  name = "db"\n}\n'
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("Microsoft.Storage", findings[0])

    def test_catches_a_service_endpoint_list_that_dropped_storage(self):
        findings = subnet_service_endpoint_findings(
            'resource "azurerm_subnet" "database" {\n'
            '  name              = "db"\n'
            '  service_endpoints = ["Microsoft.KeyVault"]\n}\n'
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("Microsoft.KeyVault", findings[0])

    def test_a_missing_database_subnet_is_a_finding(self):
        findings = subnet_service_endpoint_findings("")
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("found to check", findings[0])

    def test_catches_the_completely_ruleless_tier(self):
        # The real pre-fix state of this repository: inbound rules only.
        text = SUBNETS + rule_text(
            "db_in",
            direction='"Inbound"',
            destination_port_range='"5432"',
            destination_address_prefix="azurerm_subnet.database.address_prefixes[0]",
        )
        findings = self._egress(text)
        self.assertEqual(len(findings), 3, findings)
        self.assertTrue(any("by default" in f for f in findings))
        self.assertTrue(any("5432" in f for f in findings))
        self.assertTrue(any("Storage" in f for f in findings))

    def test_catches_an_explicit_allow_to_the_internet(self):
        text = SUBNETS + GOOD_RULES + rule_text(
            "db_open", priority="200", destination_address_prefix='"Internet"'
        )
        findings = self._egress(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("opens the database tier to the internet", findings[0])

    def test_catches_an_allow_to_a_star_destination(self):
        text = SUBNETS + GOOD_RULES + rule_text(
            "db_open", priority="200", destination_address_prefix='"*"'
        )
        findings = self._egress(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("opens the database tier", findings[0])

    def test_catches_the_two_half_internet_split(self):
        text = (
            SUBNETS
            + GOOD_RULES
            + rule_text("half_a", priority="200", destination_address_prefix='"0.0.0.0/1"')
            + rule_text(
                "half_b", priority="210", destination_address_prefix='"128.0.0.0/1"'
            )
        )
        findings = self._egress(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("two halves", findings[0])

    def test_catches_an_open_destination_arriving_through_a_variable_default(self):
        text = (
            SUBNETS
            + GOOD_RULES
            + rule_text(
                "db_var", priority="200", destination_address_prefix="var.db_egress_to"
            )
        )
        variables = {"db_egress_to": (True, '"0.0.0.0/0"')}
        findings = self._egress(text, variables)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("0.0.0.0/0", findings[0])

    def test_a_variable_with_no_default_fails_rather_than_passes(self):
        text = (
            SUBNETS
            + GOOD_RULES
            + rule_text(
                "db_var", priority="200", destination_address_prefix="var.db_egress_to"
            )
        )
        findings = self._egress(text, {"db_egress_to": (False, None)})
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("CANNOT RESOLVE OFFLINE", findings[0])

    def test_a_destination_outside_the_grammar_fails_rather_than_passes(self):
        text = (
            SUBNETS
            + GOOD_RULES
            + rule_text(
                "db_fn",
                priority="200",
                destination_address_prefix="cidrsubnet(var.space, 4, 1)",
            )
        )
        findings = self._egress(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("CANNOT RESOLVE OFFLINE", findings[0])

    def test_catches_the_deleted_storage_allow(self):
        text = SUBNETS + rule_text(
            "db_5432",
            destination_port_range='"5432"',
            destination_address_prefix="azurerm_subnet.database.address_prefixes[0]",
        ) + rule_text(
            "db_deny",
            priority="400",
            access='"Deny"',
            protocol='"*"',
            destination_port_range='"*"',
            destination_address_prefix='"Internet"',
        )
        findings = self._egress(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("write-ahead-log archival", findings[0])

    def test_catches_the_deleted_intra_subnet_allow(self):
        text = SUBNETS + rule_text("db_storage", priority="110") + rule_text(
            "db_deny",
            priority="400",
            access='"Deny"',
            protocol='"*"',
            destination_port_range='"*"',
            destination_address_prefix='"Internet"',
        )
        findings = self._egress(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("high availability and replication", findings[0])

    def test_catches_a_deny_that_outranks_the_required_allows(self):
        text = SUBNETS + rule_text(
            "db_5432",
            priority="300",
            destination_port_range='"5432"',
            destination_address_prefix="azurerm_subnet.database.address_prefixes[0]",
        ) + rule_text("db_storage", priority="310") + rule_text(
            "db_deny",
            priority="200",
            access='"Deny"',
            protocol='"*"',
            destination_port_range='"*"',
            destination_address_prefix='"Internet"',
        )
        findings = self._egress(text)
        self.assertEqual(len(findings), 2, findings)
        self.assertTrue(all("lower number wins" in f for f in findings))

    def test_catches_a_deny_above_the_azure_default(self):
        text = SUBNETS + rule_text(
            "db_5432",
            destination_port_range='"5432"',
            destination_address_prefix="azurerm_subnet.database.address_prefixes[0]",
        ) + rule_text("db_storage", priority="110") + rule_text(
            "db_deny",
            priority="65100",
            access='"Deny"',
            protocol='"*"',
            destination_port_range='"*"',
            destination_address_prefix='"Internet"',
        )
        findings = self._egress(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("by default", findings[0])

    def test_an_inline_security_rule_is_read_too(self):
        # Moving a rule into the NSG block must not hide it.
        text = (
            'resource "azurerm_subnet" "database" {\n  name = "db"\n}\n'
            'resource "azurerm_network_security_group" "database" {\n'
            '  name = "nsg-db"\n'
            "  security_rule {\n"
            '    name                       = "open"\n'
            "    priority                   = 200\n"
            '    direction                  = "Outbound"\n'
            '    access                     = "Allow"\n'
            '    protocol                   = "*"\n'
            '    source_port_range          = "*"\n'
            '    destination_port_range     = "*"\n'
            "    source_address_prefix      = azurerm_subnet.database.address_prefixes[0]\n"
            '    destination_address_prefix = "Internet"\n'
            "  }\n}\n"
        ) + GOOD_RULES
        findings = self._egress(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("opens the database tier", findings[0])

    def test_a_commented_out_rule_is_not_read(self):
        text = SUBNETS + GOOD_RULES + "# " + rule_text(
            "db_open", priority="200", destination_address_prefix='"Internet"'
        ).replace("\n", "\n# ")
        self.assertEqual(self._egress(text), [])

    # ─── association, routing, endpoint ingress ──────────────────────────────

    def test_an_unattached_database_nsg_is_a_finding(self):
        findings = association_findings(SUBNETS)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("filter nothing", findings[0])

    def test_the_real_association_passes(self):
        text = SUBNETS + (
            'resource "azurerm_subnet_network_security_group_association" "database" {\n'
            "  subnet_id                 = azurerm_subnet.database.id\n"
            "  network_security_group_id = azurerm_network_security_group.database.id\n}\n"
        )
        self.assertEqual(association_findings(text), [])

    def test_a_route_table_on_the_database_subnet_is_a_finding(self):
        text = SUBNETS + (
            'resource "azurerm_subnet_route_table_association" "database" {\n'
            "  subnet_id      = azurerm_subnet.database.id\n"
            "  route_table_id = azurerm_route_table.egress.id\n}\n"
        )
        findings = route_table_findings(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("unsupported", findings[0])

    def test_a_route_table_on_another_subnet_is_not_a_finding(self):
        text = SUBNETS + (
            'resource "azurerm_subnet_route_table_association" "aca" {\n'
            "  subnet_id      = azurerm_subnet.container_apps_infra.id\n"
            "  route_table_id = azurerm_route_table.egress.id\n}\n"
        )
        self.assertEqual(route_table_findings(text), [])

    def test_endpoint_ingress_from_the_database_tier_is_a_finding(self):
        text = (
            SUBNETS
            + 'resource "azurerm_network_security_group" "private_endpoints" {\n  name = "nsg-pe"\n}\n'
            + rule_text(
                "pe_from_db",
                direction='"Inbound"',
                network_security_group_name="azurerm_network_security_group.private_endpoints.name",
                destination_address_prefix="azurerm_subnet.private_endpoints.address_prefixes[0]",
            )
        )
        findings = endpoint_ingress_findings(text, {})
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("a caller that cannot exist", findings[0])

    # ─── private endpoints ───────────────────────────────────────────────────

    def test_an_unpinned_private_endpoint_is_a_finding(self):
        module = (
            'resource "azurerm_private_endpoint" "mystery" {\n'
            "  private_service_connection {\n"
            '    subresource_names = ["sqlServer"]\n'
            "  }\n}\n"
        )
        findings = private_endpoint_findings(module)
        self.assertTrue(any("not pinned" in f for f in findings), findings)
        self.assertTrue(any("billed per hour" in f for f in findings), findings)

    def test_a_removed_private_endpoint_is_a_finding(self):
        findings = private_endpoint_findings("")
        self.assertEqual(len(findings), len(PINNED_PRIVATE_ENDPOINTS), findings)
        self.assertTrue(all("no longer declared" in f for f in findings))

    def test_a_changed_subresource_is_a_finding(self):
        module = (
            'resource "azurerm_private_endpoint" "keyvault" {\n'
            "  private_service_connection {\n"
            '    subresource_names = ["blob"]\n'
            "  }\n}\n"
            'resource "azurerm_private_endpoint" "storage_blob" {\n'
            "  private_service_connection {\n"
            '    subresource_names = ["blob"]\n'
            "  }\n}\n"
            'resource "azurerm_private_endpoint" "foundry" {\n'
            "  private_service_connection {\n"
            '    subresource_names = ["account"]\n'
            "  }\n}\n"
        )
        findings = private_endpoint_findings(module)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("pinned as `vault`", findings[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
