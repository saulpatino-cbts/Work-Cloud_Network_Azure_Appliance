# =============================================================================
# Azure-published identifiers used by this module
# =============================================================================
#
# AZURE ARCH-26 class (board issue #75, sibling of AWS ARCH-26/ARCH-27).
#
# A Front Door managed rule set is named by two strings that Microsoft
# publishes and this repository does not choose. Nothing in the tree resolves
# them: the azurerm provider validates `managed_rule.type` and
# `managed_rule.version` with `StringIsNotEmpty` only (provider source,
# internal/services/cdn/resources/cdn_frontdoor_firewall_policy/r_schema.go,
# read 2026-12-12), and there is no data source anywhere in azurerm that lists
# the available managed rule set definitions -- the PowerShell equivalent is
# `Get-AzFrontDoorWafManagedRuleSetDefinition`, and the provider's one Front
# Door firewall data source, `azurerm_cdn_frontdoor_firewall_policy`, reads an
# existing policy's name, mode, SKU and endpoints and exposes no rule sets at
# all. So `terraform validate` and `terraform plan` both accept any pair of
# strings and the service rejects a wrong one only when it creates the policy.
# No environment of this appliance has ever been deployed, so nothing has ever
# exercised these two values.
#
# They are therefore pinned here, each quoted verbatim from the Microsoft Learn
# page named directly above it, and guarded by
# scripts/ci/test_frontdoor_managed_rule_sets.py, which sweeps the whole
# Terraform tree and the workflows so a second rule set cannot enter the
# repository without its citation.
#
# Pages, read 2026-12-12:
#   DRS upgrade page:
#     https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/upgrade-ruleset-version
#   support policy page:
#     https://learn.microsoft.com/en-us/azure/web-application-firewall/ruleset-support-policy

locals {
  # The Default Rule Set this policy runs.
  #
  # It was "DefaultRuleSet" / "1.0" until 2026-12-12, and that pair could no
  # longer have created this policy: the support policy page gives DRS 1.2,
  # 1.1 and 1.0 a "New policy creation end date" of June 1, 2026, which had
  # passed. The appliance has never been deployed, so the first
  # `terraform apply` of the Front Door stack would have been rejected by the
  # service with nothing in the repository able to see it coming -- exactly
  # the failure the sibling appliance hit with its CloudFront policy IDs.
  frontdoor_default_rule_set = {
    # DRS upgrade page, verbatim: `$targetType = "Microsoft_DefaultRuleSet"`,
    # and "On Front Door, the current ruleset type is `DefaultRuleSet`
    # (DRS 1.0) or `Microsoft_DefaultRuleSet` (DRS 1.1 and later)." The type
    # string is part of the version choice, not independent of it.
    type = "Microsoft_DefaultRuleSet"
    # support policy page, Front Door pivot, Default rulesets table: DRS 2.2,
    # released February 2026, support status Supported, with no end date
    # defined for either new policies or existing ones. It is the latest
    # version (N), which that page tells users to prefer.
    version = "2.2"
  }
}
