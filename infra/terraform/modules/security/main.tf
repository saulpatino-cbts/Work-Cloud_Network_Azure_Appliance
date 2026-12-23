locals {
  frontdoor_origin_name      = "${var.name_prefix}-afd-origin"
  frontdoor_route_name       = "${var.name_prefix}-afd-route"
  use_custom_domain          = var.frontdoor_custom_domain_host_name != ""
  use_custom_domain_dns_zone = local.use_custom_domain && var.frontdoor_custom_domain_dns_zone_id != null
  use_customer_managed_tls   = var.frontdoor_secret_versionless_id != null && var.frontdoor_certificate_type == "CustomerCertificate"

  # #156: the `_dnsauth` record Front Door validates the custom domain with,
  # named `_dnsauth.{subdomain}` relative to the zone, `_dnsauth` at the apex
  # (https://learn.microsoft.com/azure/frontdoor/domain#domain-validation,
  # updated 2026-12-15, read 2026-12-22). Empty when no zone is given.
  dns_zone_parts = local.use_custom_domain_dns_zone ? regex(
    "(?i)^/subscriptions/([^/]+)/resourceGroups/([^/]+)/providers/Microsoft\\.Network/dnszones/([^/]+)$",
    var.frontdoor_custom_domain_dns_zone_id
  ) : []
  dns_zone_subscription_id   = local.use_custom_domain_dns_zone ? lower(local.dns_zone_parts[0]) : ""
  dns_zone_resource_group    = local.use_custom_domain_dns_zone ? local.dns_zone_parts[1] : ""
  dns_zone_name              = local.use_custom_domain_dns_zone ? lower(trimsuffix(local.dns_zone_parts[2], ".")) : ""
  custom_domain_host         = lower(trimsuffix(var.frontdoor_custom_domain_host_name, "."))
  custom_domain_in_dns_zone  = local.use_custom_domain_dns_zone && (local.custom_domain_host == local.dns_zone_name || endswith(local.custom_domain_host, ".${local.dns_zone_name}"))
  dns_validation_record_name = local.custom_domain_host == local.dns_zone_name ? "_dnsauth" : "_dnsauth.${trimsuffix(local.custom_domain_host, ".${local.dns_zone_name}")}"

  # Private endpoints on Azure Container Apps only support inbound HTTP traffic
  # (https://learn.microsoft.com/azure/container-apps/how-to-integrate-with-azure-front-door#add-a-route).
  # "HttpsOnly" forwarding would break the origin the moment Private Link is
  # enabled, so let Front Door match whatever the client used instead of
  # forcing HTTPS to an origin that can't accept it over the private link.
  frontdoor_forwarding_protocol = var.frontdoor_private_link_enabled ? "MatchRequest" : "HttpsOnly"
}

resource "azurerm_private_dns_zone" "blob" {
  name                = "privatelink.blob.core.windows.net"
  resource_group_name = var.resource_group_name
}

resource "azurerm_private_dns_zone" "keyvault" {
  name                = "privatelink.vaultcore.azure.net"
  resource_group_name = var.resource_group_name
}

# PostgreSQL Flexible Server with VNet integration (delegated subnet).
# Azure registers the server via a hash-named A record in this zone
# (e.g. c2779f1c3041.privatelink.postgres.database.azure.com → private IP).
# The server FQDN's public CNAME points directly to that hash name, so the
# private zone resolves it correctly from within the VNet.
resource "azurerm_private_dns_zone" "postgres" {
  name                = "privatelink.postgres.database.azure.com"
  resource_group_name = var.resource_group_name
}

resource "azurerm_private_dns_zone" "cognitiveservices" {
  name                = "privatelink.cognitiveservices.azure.com"
  resource_group_name = var.resource_group_name
}

resource "azurerm_private_dns_zone" "openai" {
  name                = "privatelink.openai.azure.com"
  resource_group_name = var.resource_group_name
}

resource "azurerm_private_dns_zone" "services_ai" {
  name                = "privatelink.services.ai.azure.com"
  resource_group_name = var.resource_group_name
}

resource "azurerm_private_dns_zone_virtual_network_link" "blob" {
  name                  = "${var.name_prefix}-pdns-blob"
  resource_group_name   = var.resource_group_name
  private_dns_zone_name = azurerm_private_dns_zone.blob.name
  virtual_network_id    = var.virtual_network_id
}

resource "azurerm_private_dns_zone_virtual_network_link" "keyvault" {
  name                  = "${var.name_prefix}-pdns-kv"
  resource_group_name   = var.resource_group_name
  private_dns_zone_name = azurerm_private_dns_zone.keyvault.name
  virtual_network_id    = var.virtual_network_id
}

resource "azurerm_private_dns_zone_virtual_network_link" "postgres" {
  name                  = "${var.name_prefix}-pdns-pg"
  resource_group_name   = var.resource_group_name
  private_dns_zone_name = azurerm_private_dns_zone.postgres.name
  virtual_network_id    = var.virtual_network_id
}

resource "azurerm_private_dns_zone_virtual_network_link" "cognitiveservices" {
  name                  = "${var.name_prefix}-pdns-cog"
  resource_group_name   = var.resource_group_name
  private_dns_zone_name = azurerm_private_dns_zone.cognitiveservices.name
  virtual_network_id    = var.virtual_network_id
}

resource "azurerm_private_dns_zone_virtual_network_link" "openai" {
  name                  = "${var.name_prefix}-pdns-oai"
  resource_group_name   = var.resource_group_name
  private_dns_zone_name = azurerm_private_dns_zone.openai.name
  virtual_network_id    = var.virtual_network_id
}

resource "azurerm_private_dns_zone_virtual_network_link" "services_ai" {
  name                  = "${var.name_prefix}-pdns-sai"
  resource_group_name   = var.resource_group_name
  private_dns_zone_name = azurerm_private_dns_zone.services_ai.name
  virtual_network_id    = var.virtual_network_id
}

# Private endpoints attach to resources (Cognitive Services/Foundry account,
# storage, Key Vault) created in other modules. Terraform's implicit dependency
# via the *_id inputs only guarantees the resource exists — not that it has
# reached a terminal provisioning state. Azure rejects a private-endpoint
# connection against a still-provisioning Cognitive Services account with
# "RequestConflict: provisioning state is not terminal". This delay lets the
# targets settle before any PE is created.
resource "time_sleep" "private_endpoint_settle" {
  create_duration = var.private_endpoint_settle_duration

  triggers = {
    # The empty-string substitute keeps the trigger byte-identical in saas mode
    # (join() rejects null elements), so introducing ai_mode does not replace
    # the sleep. Not coalesce(): it errors when every argument is null/empty.
    targets = join(",", [
      var.storage_account_id,
      var.key_vault_id,
      var.foundry_account_id != null ? var.foundry_account_id : "",
    ])
  }
}

resource "azurerm_private_endpoint" "storage_blob" {
  name                = "${var.name_prefix}-pep-blob"
  location            = var.location
  resource_group_name = var.resource_group_name
  subnet_id           = var.private_endpoint_subnet_id

  private_service_connection {
    name                           = "${var.name_prefix}-pep-psc-blob"
    private_connection_resource_id = var.storage_account_id
    subresource_names              = ["blob"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "pdzg-storage-blob"
    private_dns_zone_ids = [azurerm_private_dns_zone.blob.id]
  }

  depends_on = [time_sleep.private_endpoint_settle]
}

resource "azurerm_private_endpoint" "keyvault" {
  name                = "${var.name_prefix}-pep-kv"
  location            = var.location
  resource_group_name = var.resource_group_name
  subnet_id           = var.private_endpoint_subnet_id

  private_service_connection {
    name                           = "${var.name_prefix}-pep-psc-kv"
    private_connection_resource_id = var.key_vault_id
    subresource_names              = ["vault"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "pdzg-keyvault"
    private_dns_zone_ids = [azurerm_private_dns_zone.keyvault.id]
  }

  depends_on = [time_sleep.private_endpoint_settle]
}

# Present only when a Foundry account exists (workload ai_mode = saas). The
# cognitive/openai/services_ai private DNS zones above stay unconditional: they
# cost pennies and removing them would add churn for no functional gain.
resource "azurerm_private_endpoint" "foundry" {
  count               = var.foundry_account_id != null ? 1 : 0
  name                = "${var.name_prefix}-pep-aif"
  location            = var.location
  resource_group_name = var.resource_group_name
  subnet_id           = var.private_endpoint_subnet_id

  private_service_connection {
    name                           = "${var.name_prefix}-pep-psc-aif"
    private_connection_resource_id = var.foundry_account_id
    subresource_names              = ["account"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name = "pdzg-cognitiveservices"
    private_dns_zone_ids = [
      azurerm_private_dns_zone.cognitiveservices.id,
      azurerm_private_dns_zone.openai.id,
      azurerm_private_dns_zone.services_ai.id
    ]
  }

  depends_on = [time_sleep.private_endpoint_settle]
}

# Adding count re-addresses the live private endpoint; without this the plan
# destroys and recreates it. Module-relative address applies to every instance
# of this module. Safe to delete once every environment has applied.
moved {
  from = azurerm_private_endpoint.foundry
  to   = azurerm_private_endpoint.foundry[0]
}

resource "azurerm_cdn_frontdoor_profile" "platform" {
  name                = "${var.name_prefix}-afd"
  resource_group_name = var.resource_group_name
  sku_name            = "Premium_AzureFrontDoor"
}

resource "azurerm_cdn_frontdoor_secret" "platform" {
  count                    = local.use_customer_managed_tls ? 1 : 0
  name                     = "${var.name_prefix}-afd-cert"
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.platform.id

  secret {
    customer_certificate {
      key_vault_certificate_id = var.frontdoor_certificate_pfx_path != null ? azurerm_key_vault_certificate.frontdoor[0].versionless_secret_id : var.frontdoor_secret_versionless_id
    }
  }
}

resource "azurerm_cdn_frontdoor_endpoint" "platform" {
  name                     = "${var.name_prefix}-afd-ep"
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.platform.id
}

resource "azurerm_cdn_frontdoor_origin_group" "web" {
  name                     = "${var.name_prefix}-afd-og"
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.platform.id

  load_balancing {}
  health_probe {
    interval_in_seconds = 120
    path                = "/api/health"
    protocol            = "Https"
    request_type        = "GET"
  }
}

resource "azurerm_cdn_frontdoor_origin" "web" {
  name                           = local.frontdoor_origin_name
  cdn_frontdoor_origin_group_id  = azurerm_cdn_frontdoor_origin_group.web.id
  enabled                        = true
  host_name                      = var.web_container_app_fqdn
  http_port                      = 80
  https_port                     = 443
  origin_host_header             = var.web_container_app_fqdn
  priority                       = 1
  weight                         = 1000
  certificate_name_check_enabled = true

  dynamic "private_link" {
    for_each = var.frontdoor_private_link_enabled ? [1] : []
    content {
      location               = var.location
      private_link_target_id = var.container_app_environment_id
      request_message        = var.frontdoor_private_link_request_message
      target_type            = var.frontdoor_private_link_target_type
    }
  }
}

resource "azurerm_cdn_frontdoor_custom_domain" "platform" {
  count                    = local.use_custom_domain ? 1 : 0
  name                     = "${var.name_prefix}-afd-domain"
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.platform.id
  dns_zone_id              = local.use_custom_domain_dns_zone ? var.frontdoor_custom_domain_dns_zone_id : null
  host_name                = var.frontdoor_custom_domain_host_name

  tls {
    certificate_type        = var.frontdoor_certificate_type
    minimum_version         = var.frontdoor_minimum_tls_version
    cdn_frontdoor_secret_id = local.use_customer_managed_tls ? azurerm_cdn_frontdoor_secret.platform[0].id : null
  }
}

data "azurerm_client_config" "dns_validation" {
  count = local.use_custom_domain_dns_zone ? 1 : 0
}

# #156 (Azure counterpart of the AWS Route 53 validation-record implementation). Writes only
# the ownership TXT record into the customer's zone. Front Door can issue and
# renew its managed certificate once domain validation and routing are complete.
# The CNAME to the endpoint is the customer's: the appliance does not take over
# traffic routing.
# If Front Door regenerates the token (Pending revalidation), the next plan
# shows this record changing and 350/360 report it as drift until applied.
resource "azurerm_dns_txt_record" "frontdoor_validation" {
  count               = local.use_custom_domain_dns_zone ? 1 : 0
  name                = local.dns_validation_record_name
  zone_name           = local.dns_zone_name
  resource_group_name = local.dns_zone_resource_group
  ttl                 = var.frontdoor_custom_domain_dns_txt_ttl

  record {
    value = azurerm_cdn_frontdoor_custom_domain.platform[0].validation_token
  }

  dynamic "record" {
    for_each = var.frontdoor_custom_domain_dns_txt_additional_values
    content {
      value = record.value
    }
  }

  lifecycle {
    precondition {
      condition     = local.custom_domain_in_dns_zone
      error_message = "frontdoor_custom_domain_host_name '${var.frontdoor_custom_domain_host_name}' is not inside DNS zone '${local.dns_zone_name}' named by frontdoor_custom_domain_dns_zone_id."
    }
    precondition {
      condition     = lower(local.dns_zone_resource_group) == lower(var.resource_group_name)
      error_message = "The Azure DNS zone must be in the workload resource group '${var.resource_group_name}', where the environment deploy identity has Network Contributor. A zone in another resource group needs an explicitly scoped DNS Zone Contributor grant before this feature can support it."
    }
    precondition {
      condition     = local.dns_zone_subscription_id == lower(data.azurerm_client_config.dns_validation[0].subscription_id)
      error_message = "The DNS zone in frontdoor_custom_domain_dns_zone_id is in subscription '${local.dns_zone_subscription_id}', not the deployment subscription. Move the zone, or leave the variable unset and create the _dnsauth TXT record by hand."
    }
  }
}

resource "azurerm_cdn_frontdoor_firewall_policy" "platform" {
  # Azure requires WAF policy names to be alphanumeric only — no hyphens allowed.
  name                = "${replace(var.name_prefix, "-", "")}fdfp"
  resource_group_name = var.resource_group_name
  sku_name            = "Premium_AzureFrontDoor"

  # Signed off per GitHub issue #111 — the narrow, field-specific exclusion
  # set below (rather than a blanket path-based Allow) is the approved
  # mitigation for the two known Auth.js/DRS false-positive sources on the
  # sign-in path. var.frontdoor_waf_mode defaults to
  # "Prevention"; keep monitoring FrontDoorWebApplicationFirewallLog for any
  # Block on /auth/* or /api/auth/* after each deploy.
  mode = var.frontdoor_waf_mode

  # Auth.js v5 Server Actions POST to /auth/signin with a Next-Action header
  # and text/plain body — both of which trigger OWASP anomaly scoring rules.
  # The OAuth callback arrives at /api/auth/callback/* with
  # long JWT-like ?code= and ?state= params that trigger SQLI rules.
  #
  # A prior version of this policy used a blanket "Allow" custom rule on all
  # of /auth/* and /api/auth/*, which terminated WAF evaluation for the entire
  # authentication surface — no OWASP inspection at all on a high-value attack
  # target. That has been removed in favor of the narrow, field-specific
  # exclusions below, which only exempt the exact params/cookies/headers known
  # to false-positive and leave every other part of the request (other query
  # args, other headers) fully inspected by the managed rule set.
  #
  # KNOWN GAP: per Microsoft Learn (learn.microsoft.com/azure/web-application-
  # firewall/afds/waf-front-door-exclusion#body-contents-inspection), the raw
  # text/plain Server Action body itself cannot be excluded via an exclusion
  # list — unparsed body content surfaces in WAF logs as InitialBodyContents /
  # DecodedInitialBodyContents, which exclusions don't support. Signed off in
  # issue #111 as an accepted residual risk covered by log monitoring: if the
  # sign-in POST body ever trips a rule in Prevention mode, the fix is a
  # narrowly-scoped managed_rule.override on the specific rule_id that fires —
  # not a reintroduction of the broad path-based Allow rule.
  # The rule set identifiers are Microsoft-published values that nothing here
  # resolves before apply — see the AZURE ARCH-26 note in locals.tf for why
  # they live there with their citations, and why no plan-time lookup exists.
  #
  # `action` is the rule set action: on DRS 2.x it is what happens once the
  # anomaly score reaches 5, not what happens on each rule match (azurerm
  # `managed_rule.action`: "The action to perform for all default rule set
  # rules when the managed rule is matched or when the anomaly score is 5 or
  # greater depending on which version of the default rule set you are
  # using"). Block is the same intent this policy has always had.
  managed_rule {
    type    = local.frontdoor_default_rule_set.type
    version = local.frontdoor_default_rule_set.version
    action  = "Block"

    exclusion {
      match_variable = "QueryStringArgNames"
      operator       = "Equals"
      selector       = "code"
    }

    exclusion {
      match_variable = "QueryStringArgNames"
      operator       = "Equals"
      selector       = "state"
    }

    exclusion {
      match_variable = "QueryStringArgNames"
      operator       = "Equals"
      selector       = "session_state"
    }

    exclusion {
      match_variable = "RequestCookieNames"
      operator       = "StartsWith"
      selector       = "authjs."
    }

    exclusion {
      match_variable = "RequestCookieNames"
      operator       = "StartsWith"
      selector       = "__Secure-authjs."
    }

    exclusion {
      match_variable = "RequestCookieNames"
      operator       = "StartsWith"
      selector       = "__Host-authjs."
    }

    # Next.js Server Actions marker header — Auth.js v5's /auth/signin POST
    # sends this, and its value has tripped anomaly-scoring rules in testing.
    exclusion {
      match_variable = "RequestHeaderNames"
      operator       = "Equals"
      selector       = "Next-Action"
    }
  }
}

# =============================================================================
# AZURE ARCH-17 (board issue #60) — strip viewer-supplied client-IP headers
# =============================================================================
#
# The core's break-glass admin rate limiter keys its bucket on the trusted
# edge header for the appliance's cloud. On Azure that header is
# `X-Azure-SocketIP`, read in the core's
# apps/cna-web/lib/trusted-client-ip.ts (TRUSTED_EDGE_BY_CLOUD.azure), and it
# is the ONLY header the core reads for a client address on this cloud. If a
# viewer can contribute to it, the limiter buckets whoever the caller claims
# to be and the control is worthless.
#
# Microsoft Learn, "Protocol support for HTTP headers in Azure Front Door"
# (https://learn.microsoft.com/azure/frontdoor/front-door-http-headers-protocol,
# read 2026-12-12):
#
#   "Azure Front Door accepts most headers for the incoming request without
#    modifying them. Some reserved headers are removed from the incoming
#    request if sent, including headers with the `X-FD-*` prefix."
#
#   X-Azure-SocketIP: "Represents the socket IP address associated with the
#    TCP connection that the current request originated from. A request's
#    client IP address might not be equal to its socket IP address because the
#    client IP can be arbitrarily overwritten by a user."
#
#   X-Azure-ClientIP: "Represents the client IP address associated with the
#    request being processed. For example, a request coming from a proxy might
#    add the X-Forwarded-For header to indicate the IP address of the original
#    caller."
#
# So: Front Door strips only `X-FD-*` from the viewer request, and the client
# IP is explicitly documented as user-overwritable. Neither `X-Azure-SocketIP`
# nor `X-Azure-ClientIP` is on the list of reserved headers a rule set may not
# modify — that list, on
# https://learn.microsoft.com/azure/frontdoor/front-door-rules-engine-actions
# (read 2026-12-12), is: Accept-Ranges, Host, Connection, Content-Length,
# Transfer-Encoding, TE, Last-Modified, Keep-Alive, Expect, Upgrade,
# If-Modified-Since, If-Unmodified-Since, If-None-Match, If-Match, Range,
# If-Range, X-Ms-Via, X-Ms-Force-Refresh, X-MSEdge-Ref, Warning, Forwarded,
# Via, X-Forwarded-For, X-Forwarded-Proto, X-Forwarded-Host,
# X-Azure-RequestChain, X-Azure-FDID, X-Azure-RequestChainv2, X-Azure-Ref,
# plus anything prefixed `x-ec` or `x-fd`. The two headers below are absent
# from it, so this Delete is a documented, supported action on them.
#
# WHY `Delete` AND NOT `Overwrite` WITH `{socket_ip}`.
# The same page defines Delete as "If the header specified in the rule is
# present, the header gets deleted from the request", and Overwrite as "the
# specified value overwrites the existing value". A server variable
# `{socket_ip}` exists and would carry the right address
# (https://learn.microsoft.com/azure/frontdoor/rule-set-server-variables,
# read 2026-12-12). It is still the wrong choice here, because Microsoft does
# not document whether a rule set runs before or after Front Door appends its
# own `X-Azure-SocketIP`. The routing article
# (https://learn.microsoft.com/azure/frontdoor/front-door-routing-architecture,
# read 2026-12-12) orders the edge as: evaluate WAF -> match a route ->
# evaluate rule sets -> return cached response -> select origin -> "Finally,
# the request is forwarded to the origin", and the header table above is
# described as what Front Door "appends" on the way to the backend — which
# reads as rule set first, append second, but the pages never say so. Work out
# both orderings:
#
#   Delete, rule set first:  viewer value removed, Front Door then adds its
#                            own -> exactly one value -> core trusts it.
#   Delete, append first:    both removed -> header absent -> core's
#                            `header-missing` -> "edge-absent" bucket
#                            (3/hour). Never spoofable, but NOT harmless:
#                            read the warning below.
#   Overwrite, rule 1st:     Front Door appends -> "<socket>, <socket>" ->
#                            core's `header-not-single-value` -> every
#                            legitimate break-glass login lands in the
#                            "edge-rejected" bucket (2/hour).
#
# Delete is the only one of the two that can never leave a viewer-influenced
# value at the origin, so Delete it is. "Safe" means not spoofable; it does
# NOT mean without consequence.
#
# WHAT THE append-first ORDERING WOULD COST, stated plainly. The core gives
# `header-missing` its own bucket, `edge-absent`, deliberately separate from
# `edge-rejected`, so that the budget an operator needs during an edge outage
# cannot be drained by someone coming through the edge. If Azure appends
# after the rule set runs, EVERY request through Front Door — the operator's
# and an anonymous caller's alike — lands in that one shared key with its
# 3-attempts-per-hour budget. Break-glass admin login would then be close to
# unusable in normal operation and deniable by anyone who can reach the
# endpoint: exactly the failure the core's split was built to prevent. It
# fails closed rather than open, which is why this is still the right action,
# but it is a conditional loss of the break-glass path, not a free fallback.
#
# So: which ordering Azure implements is NOT established here. Nothing in
# this repository has ever been deployed and no request has been made through
# a real Front Door; the Learn routing-architecture page does not state it.
# FIRST-DEPLOY ACCEPTANCE STEP, which is the only thing that settles it: send
# one request through the deployed endpoint and confirm the origin receives
# exactly one `X-Azure-SocketIP` carrying the caller's address. If it receives
# none, this rule must be removed and the control redesigned with the core
# (a separate, appliance-set header the rules engine Overwrites would do it).
# Tracked as the follow-up issue linked from #60.
#
# `X-Azure-ClientIP` is deleted alongside it even though the core no longer
# reads it (it did, wrongly, before CORE T-712): nothing downstream should be
# able to pick up a viewer-authored address under an Azure-looking name.
resource "azurerm_cdn_frontdoor_rule_set" "platform" {
  # Rule set names are alphanumeric only, the same constraint the WAF policy
  # name above carries, so the prefix's hyphens are stripped the same way.
  name                     = "${replace(var.name_prefix, "-", "")}rules"
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.platform.id
}

resource "azurerm_cdn_frontdoor_rule" "strip_viewer_client_ip_headers" {
  name                      = "stripViewerClientIpHeaders"
  cdn_frontdoor_rule_set_id = azurerm_cdn_frontdoor_rule_set.platform.id
  # azurerm's own guidance for this resource (provider docs at v4.81.0, read
  # 2026-12-12): "The order value should be sequential and begin at `1`", and
  # "A Front Door Rule with a lesser order value will be applied before a rule
  # with a greater order value." So 1 is the first conventional slot, NOT an
  # absolute guarantee of running first: a rule added later at `0` would sort
  # ahead of it (the docs give 0 its own meaning — such a rule "do[es] not
  # require any conditions and the actions will always be applied"). What
  # actually keeps this rule effective is
  # scripts/ci/test_frontdoor_viewer_header_strip.py, which fails the build on
  # any rule in this set that sorts at or before it and stops evaluation, and
  # on any Append or Overwrite of these two headers anywhere in the tree.
  order = 1
  # Never stop here: a later rule must still run. Continue is also the
  # provider's default; it is written out because the value is load-bearing.
  behavior_on_match = "Continue"

  # Required by the provider, not optional style. azurerm v4.81.0's docs for
  # this resource carry an error-level note: "The Rules resource **must**
  # include a `depends_on` meta-argument which references the
  # `azurerm_cdn_frontdoor_origin` and the `azurerm_cdn_frontdoor_origin_group`."
  # Without it Terraform may create the rule alongside or before them, because
  # the only implicit edge this resource has runs through the rule set to the
  # profile. No environment here has ever been applied, so the first apply is
  # the one that would hit it.
  depends_on = [
    azurerm_cdn_frontdoor_origin_group.web,
    azurerm_cdn_frontdoor_origin.web,
  ]

  # No `conditions` block: the headers are stripped from every request on this
  # route, not only from the break-glass path. A condition is one more thing
  # that can be wrong, and there is no request for which a viewer-authored
  # X-Azure-SocketIP is wanted at the origin.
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

resource "azurerm_cdn_frontdoor_route" "web" {
  # AZURE #125 / core #260: the 30-day delivery portal link is
  # `/api/portal/<token>` on the web tier, which answers 302 to a 300-second
  # storage SAS with `Cache-Control: private, no-store`. It reaches the web
  # origin through this "/*" route; do not add a narrower route, a `cache`
  # block, a caching override or a Cache-Control rewrite -- a cached 302 hands
  # one client another client's credential and outlives revocation.
  # scripts/ci/test_frontdoor_portal_route_no_cache.py enforces this. The
  # token is in the URL path, so Front Door access logs (FrontDoorAccessLog,
  # requestUri) record it; see #125 for that residual risk.
  name                          = local.frontdoor_route_name
  cdn_frontdoor_endpoint_id     = azurerm_cdn_frontdoor_endpoint.platform.id
  cdn_frontdoor_origin_group_id = azurerm_cdn_frontdoor_origin_group.web.id
  cdn_frontdoor_origin_ids      = [azurerm_cdn_frontdoor_origin.web.id]
  supported_protocols           = ["Http", "Https"]
  patterns_to_match             = ["/*"]
  forwarding_protocol           = local.frontdoor_forwarding_protocol
  https_redirect_enabled        = true
  # Keep the azurefd.net endpoint routable even when a custom domain is bound.
  # This enables synthetic monitors/appliances to target the stable default hostname.
  link_to_default_domain          = true
  cdn_frontdoor_custom_domain_ids = local.use_custom_domain ? [azurerm_cdn_frontdoor_custom_domain.platform[0].id] : []
  # AZURE ARCH-17 (#60). A rule set does nothing until a route references it.
  # This route is the only one on the profile and matches "/*", so binding it
  # here covers every request that reaches the origin through Front Door.
  cdn_frontdoor_rule_set_ids = [azurerm_cdn_frontdoor_rule_set.platform.id]
}

resource "azurerm_cdn_frontdoor_security_policy" "platform" {
  name                     = "${var.name_prefix}-afd-sec"
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.platform.id

  security_policies {
    firewall {
      cdn_frontdoor_firewall_policy_id = azurerm_cdn_frontdoor_firewall_policy.platform.id

      association {
        domain {
          cdn_frontdoor_domain_id = azurerm_cdn_frontdoor_endpoint.platform.id
        }

        dynamic "domain" {
          for_each = local.use_custom_domain ? [azurerm_cdn_frontdoor_custom_domain.platform[0].id] : []
          content {
            cdn_frontdoor_domain_id = domain.value
          }
        }

        patterns_to_match = ["/*"]
      }
    }
  }
}

resource "azurerm_key_vault_certificate" "frontdoor" {
  count        = var.frontdoor_certificate_pfx_path != null ? 1 : 0
  name         = "afd-cert"
  key_vault_id = var.key_vault_id

  certificate {
    contents = filebase64(var.frontdoor_certificate_pfx_path)
    password = var.frontdoor_certificate_pfx_password
  }

  certificate_policy {
    issuer_parameters {
      name = "Unknown"
    }
    key_properties {
      exportable = true
      key_size   = 2048
      key_type   = "RSA"
      reuse_key  = true
    }
    secret_properties {
      content_type = "application/x-pkcs12"
    }
  }
}
