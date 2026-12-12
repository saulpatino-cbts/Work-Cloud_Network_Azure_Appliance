# ─── Alert delivery (issue #80, mirroring AWS ARCH-08) ──────────────────────
# Before this file the appliance declared no alert of any kind: the module
# shipped diagnostic settings and flow logs, which record, and nothing that
# tells a person. The three defect shapes AWS ARCH-08 found could not occur
# here because there was nothing to find them in. The answer to the issue's
# audit is therefore "none, because none were declared", and the work is to
# declare them in the shape the sibling settled on rather than invent another.
#
# The shape, taken from AWS ARCH-08 unchanged:
#
#   * The action group is created whenever alerting is on, never gated on the
#     address. An appliance a customer deploys without supplying an address
#     still raises every alert; the alert fires, changes state and is visible
#     in Azure Monitor. It just emails nobody.
#   * Every alert's action points at that action group directly, with no
#     conditional and no list that can resolve to empty. An alert with no
#     action reads as monitoring in review and notifies nobody.
#   * The recipient is a module variable with an empty default, supplied at
#     deploy time through the CNA_ALARM_NOTIFICATION_EMAIL repository variable
#     - the same name the AWS appliance uses, so the two are configured
#     identically. It is never a literal at a call site.
#
# Unlike AWS SNS, an Azure Monitor email receiver needs no confirmation from
# the recipient: once the apply lands, the address receives alerts. That makes
# the address itself the whole control, which is why it is a role or
# distribution address and never a person's.
#
# Every metric name, namespace, unit and aggregation below was read from the
# Microsoft metric references on 2026-12-12:
#   Microsoft.DBforPostgreSQL/flexibleServers -
#     https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-monitoring
#   Microsoft.Cdn/profiles -
#     https://learn.microsoft.com/azure/azure-monitor/reference/supported-metrics/microsoft-cdn-profiles-metrics
#   Microsoft.App/containerapps -
#     https://learn.microsoft.com/azure/azure-monitor/reference/supported-metrics/microsoft-app-containerapps-metrics
# terraform validate cannot check a metric name, so a wrong one would be an
# alert that is created and never fires - the same class of defect as an alert
# that is never created. scripts/ci/test_alarm_delivery.py pins each one.

resource "azurerm_monitor_action_group" "alerts" {
  count               = var.enable_alerts ? 1 : 0
  name                = "${var.diagnostic_setting_name_prefix}-ag-alerts"
  resource_group_name = var.resource_group_name
  short_name          = var.alert_action_group_short_name
  tags                = var.tags

  # Every alert below is gated on one of the four target ids, so a caller that
  # turns alerting on and passes no target would get this action group with
  # nothing pointing at it - the orphan AWS ARCH-08 found, reachable through
  # the module's own defaults. The two workload roots pass all four and the two
  # platform roots pass enable_alerts = false, so no caller in this repository
  # hits it; the precondition is here for the next one, because
  # scripts/ci/test_alarm_delivery.py only evaluates the workload roots.
  lifecycle {
    precondition {
      condition = (
        var.alert_target_postgres_server_id != null ||
        var.alert_target_frontdoor_profile_id != null ||
        var.alert_target_container_app_web_id != null ||
        var.alert_target_container_app_api_id != null
      )
      error_message = "enable_alerts is true but no alert_target_* id was supplied, which would create an action group with no alert pointing at it. Pass at least one target, or set enable_alerts = false."
    }
  }

  dynamic "email_receiver" {
    for_each = var.alert_notification_email != "" ? [var.alert_notification_email] : []
    content {
      name                    = "primary"
      email_address           = email_receiver.value
      use_common_alert_schema = true
    }
  }
}

# ─── PostgreSQL flexible server ─────────────────────────────────────
resource "azurerm_monitor_metric_alert" "postgres_cpu" {
  count               = var.enable_alerts && var.alert_target_postgres_server_id != null ? 1 : 0
  name                = "${var.diagnostic_setting_name_prefix}-alert-psql-cpu"
  resource_group_name = var.resource_group_name
  scopes              = [var.alert_target_postgres_server_id]
  description         = "PostgreSQL flexible server CPU is sustained above the threshold."
  severity            = 2
  frequency           = "PT5M"
  window_size         = "PT15M"
  tags                = var.tags

  criteria {
    metric_namespace = "Microsoft.DBforPostgreSQL/flexibleServers"
    metric_name      = "cpu_percent"
    aggregation      = "Average"
    operator         = "GreaterThan"
    threshold        = var.alert_postgres_cpu_threshold_percent
  }

  action {
    action_group_id = azurerm_monitor_action_group.alerts[0].id
  }
}

resource "azurerm_monitor_metric_alert" "postgres_storage" {
  count               = var.enable_alerts && var.alert_target_postgres_server_id != null ? 1 : 0
  name                = "${var.diagnostic_setting_name_prefix}-alert-psql-storage"
  resource_group_name = var.resource_group_name
  scopes              = [var.alert_target_postgres_server_id]
  description         = "PostgreSQL flexible server storage is close to full. A full data disk puts the server into read-only recovery."
  severity            = 1
  frequency           = "PT5M"
  window_size         = "PT15M"
  tags                = var.tags

  criteria {
    metric_namespace = "Microsoft.DBforPostgreSQL/flexibleServers"
    metric_name      = "storage_percent"
    aggregation      = "Average"
    operator         = "GreaterThan"
    threshold        = var.alert_postgres_storage_threshold_percent
  }

  action {
    action_group_id = azurerm_monitor_action_group.alerts[0].id
  }
}

# is_db_alive is 1 when the server is up and 0 when it is not. Microsoft
# documents aggregating it with MAX() to decide whether the server was up at
# all in the window, so "Maximum below 1" means it was down for the whole
# window rather than for one sample.
resource "azurerm_monitor_metric_alert" "postgres_availability" {
  count               = var.enable_alerts && var.alert_target_postgres_server_id != null ? 1 : 0
  name                = "${var.diagnostic_setting_name_prefix}-alert-psql-down"
  resource_group_name = var.resource_group_name
  scopes              = [var.alert_target_postgres_server_id]
  description         = "PostgreSQL flexible server reported itself unavailable for a whole window."
  severity            = 0
  frequency           = "PT1M"
  window_size         = "PT5M"
  tags                = var.tags

  criteria {
    metric_namespace = "Microsoft.DBforPostgreSQL/flexibleServers"
    metric_name      = "is_db_alive"
    aggregation      = "Maximum"
    operator         = "LessThan"
    threshold        = 1
  }

  action {
    action_group_id = azurerm_monitor_action_group.alerts[0].id
  }
}

# ─── Front Door ────────────────────────────────────────────────────
# The Front Door profile is the only route to the web tier, so its view of 5XX
# and of origin health is this appliance's equivalent of the sibling's two ALB
# alarms. Percentage5XX is a percentage, not a count, so the threshold is a
# rate and a quiet appliance does not alert on a single error.
resource "azurerm_monitor_metric_alert" "frontdoor_5xx" {
  count               = var.enable_alerts && var.alert_target_frontdoor_profile_id != null ? 1 : 0
  name                = "${var.diagnostic_setting_name_prefix}-alert-afd-5xx"
  resource_group_name = var.resource_group_name
  scopes              = [var.alert_target_frontdoor_profile_id]
  description         = "Front Door is returning 5XX responses to clients above the accepted rate."
  severity            = 1
  frequency           = "PT5M"
  window_size         = "PT15M"
  tags                = var.tags

  criteria {
    metric_namespace = "Microsoft.Cdn/profiles"
    metric_name      = "Percentage5XX"
    aggregation      = "Average"
    operator         = "GreaterThan"
    threshold        = var.alert_frontdoor_5xx_threshold_percent
  }

  action {
    action_group_id = azurerm_monitor_action_group.alerts[0].id
  }
}

resource "azurerm_monitor_metric_alert" "frontdoor_origin_health" {
  count               = var.enable_alerts && var.alert_target_frontdoor_profile_id != null ? 1 : 0
  name                = "${var.diagnostic_setting_name_prefix}-alert-afd-origin"
  resource_group_name = var.resource_group_name
  scopes              = [var.alert_target_frontdoor_profile_id]
  description         = "Front Door health probes to the Private Link origin are failing, so the web tier is unreachable or unhealthy."
  severity            = 1
  frequency           = "PT5M"
  window_size         = "PT15M"
  tags                = var.tags

  criteria {
    metric_namespace = "Microsoft.Cdn/profiles"
    metric_name      = "OriginHealthPercentage"
    aggregation      = "Average"
    operator         = "LessThan"
    threshold        = var.alert_frontdoor_origin_health_threshold_percent
  }

  action {
    action_group_id = azurerm_monitor_action_group.alerts[0].id
  }
}

# ─── Container Apps ───────────────────────────────────────────
# The sibling alarms on ECS CPU. That does not carry over: dev runs the
# Consumption profile with scale-to-zero, where the app spends most of its life
# at no replicas and CPU percentage is meaningless. RestartCount is the signal
# that matters for a container that cannot stay up, and it is a GA metric
# (CpuPercentage and MemoryPercentage are both marked Preview in the reference
# above). This is a deliberate divergence from the sibling, not an omission.
#
# One alert per app rather than a for_each over a map: a map argument hides
# which apps are covered from an offline reader, and the guard resolves a
# `!= null` gate but not the contents of a map a root passes.
#
# The aggregation is Maximum, not Total, and that is the whole correctness of
# these two alerts. Microsoft describes the metric as "the CUMULATIVE number of
# times the replica has restarted since it was created", emitted every minute.
# Summing a cumulative counter over a fifteen-minute window adds the same
# lifetime figure fifteen times, so one restart hours ago reads as fifteen and
# the alert fires for as long as the replica lives. Maximum reads the counter
# for what it is: the highest lifetime restart count any replica of this app is
# reporting. The threshold therefore means "a replica has restarted more than N
# times since it was created", and the alert clears when Container Apps
# replaces the replica, not on a timer - which is the honest behaviour for a
# crash-loop signal and is why the threshold is above zero.
resource "azurerm_monitor_metric_alert" "container_app_web_restarts" {
  count               = var.enable_alerts && var.alert_target_container_app_web_id != null ? 1 : 0
  name                = "${var.diagnostic_setting_name_prefix}-alert-ca-web-restarts"
  resource_group_name = var.resource_group_name
  scopes              = [var.alert_target_container_app_web_id]
  description         = "The web container app is restarting repeatedly, which usually means a crash loop rather than a scale event."
  severity            = 2
  frequency           = "PT5M"
  window_size         = "PT15M"
  tags                = var.tags

  criteria {
    metric_namespace = "Microsoft.App/containerapps"
    metric_name      = "RestartCount"
    aggregation      = "Maximum"
    operator         = "GreaterThan"
    threshold        = var.alert_container_app_restart_threshold
  }

  action {
    action_group_id = azurerm_monitor_action_group.alerts[0].id
  }
}

resource "azurerm_monitor_metric_alert" "container_app_api_restarts" {
  count               = var.enable_alerts && var.alert_target_container_app_api_id != null ? 1 : 0
  name                = "${var.diagnostic_setting_name_prefix}-alert-ca-api-restarts"
  resource_group_name = var.resource_group_name
  scopes              = [var.alert_target_container_app_api_id]
  description         = "The api container app is restarting repeatedly, which usually means a crash loop rather than a scale event."
  severity            = 2
  frequency           = "PT5M"
  window_size         = "PT15M"
  tags                = var.tags

  criteria {
    metric_namespace = "Microsoft.App/containerapps"
    metric_name      = "RestartCount"
    aggregation      = "Maximum"
    operator         = "GreaterThan"
    threshold        = var.alert_container_app_restart_threshold
  }

  action {
    action_group_id = azurerm_monitor_action_group.alerts[0].id
  }
}
