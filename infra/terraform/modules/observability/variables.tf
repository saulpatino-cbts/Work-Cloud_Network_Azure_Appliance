variable "log_analytics_workspace_id" {
  description = "Shared Log Analytics workspace ID that receives diagnostic logs and metrics."
  type        = string
}

variable "log_analytics_workspace_workspace_id" {
  description = "Workspace GUID used by Azure traffic analytics integrations."
  type        = string
}

variable "log_analytics_workspace_location" {
  description = "Azure region for the shared Log Analytics workspace."
  type        = string
}

variable "resource_group_name" {
  description = "Resource group that owns the observability helper resources."
  type        = string
}

variable "location" {
  description = "Azure region for observability helper resources."
  type        = string
}

variable "tags" {
  description = "Tags applied to observability helper resources."
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "diagnostic_targets" {
  description = "Map of diagnostic target names to Azure resource IDs."
  type        = map(string)
  nullable    = false
}

variable "manage_diagnostic_settings" {
  description = "Whether Terraform manages per-resource diagnostic settings. False drops every entry of diagnostic_targets, so azurerm_monitor_diagnostic_setting.target creates nothing and time_sleep.diagnostic_settle has no targets to wait for. Defaults FALSE: let an ALZ DeployIfNotExists policy own diagnostics (avoids the azurerm create-race with the policy's 'setByPolicy-*' setting). Every root passes var.manage_diagnostic_settings here and no workflow overrides that variable, so the effective value is the root default unless an operator exports TF_VAR_manage_diagnostic_settings. Set true only on a non-governed subscription, or to dual-ship to a separate workspace."
  type        = bool
  default     = false
}

variable "diagnostic_settings_settle_duration" {
  description = "Stabilization delay before creating diagnostic settings, allowing target resources to finish provisioning and any ALZ DeployIfNotExists diagnostic-settings remediation to settle. Prevents the azurerm create-race 'already exists' error on policy-governed subscriptions. 90s gives ALZ policy remediation ample time on busy subscriptions."
  type        = string
  default     = "90s"
}

variable "diagnostic_setting_name_prefix" {
  description = "Prefix used when naming diagnostic settings."
  type        = string
  default     = "diag"
}

variable "flow_log_target_resource_id" {
  description = "Resource ID of the virtual network whose traffic should be captured by flow logs. Required only when enable_virtual_network_flow_logs is true."
  type        = string
  default     = null
}

variable "flow_log_storage_account_id" {
  description = "Storage account used by Azure Network Watcher flow logs. Required only when enable_virtual_network_flow_logs is true."
  type        = string
  default     = null
}

variable "enable_virtual_network_flow_logs" {
  description = "Enable virtual network flow logs for the environment virtual network."
  type        = bool
  default     = false
}

variable "flow_log_retention_days" {
  description = "Retention period for virtual network flow logs."
  type        = number
  default     = 30
}

variable "flow_log_traffic_analytics_interval" {
  description = "Traffic Analytics interval in minutes for virtual network flow logs."
  type        = number
  default     = 10
}

variable "enable_alerts" {
  description = "Create the Azure Monitor action group and the metric alerts. Default true: the sibling appliance found that an observability input defaulting false, which no root passed, meant the resource was declared and never created. Both workload roots pass true; the platform roots pass false, because the resources these alerts watch all live in the workload state and an action group with no alert pointing at it is the orphan this default is meant to prevent."
  type        = bool
  default     = true
  nullable    = false
}

variable "alert_notification_email" {
  description = "Address added to the alert action group, so that alerts reach a person. Empty - the default - still creates the action group and still points every alert at it: the alerts fire, change state and are visible in Azure Monitor, but nobody is emailed. An appliance a customer deploys without supplying an address therefore applies; it just has no delivery. Supplied at deploy time through the CNA_ALARM_NOTIFICATION_EMAIL repository variable, the same name the AWS appliance uses. Use a role or distribution address: a person's address ends up in CI logs and in the Terraform plan, where it is personal data."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.alert_notification_email == "" || can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_notification_email))
    error_message = "alert_notification_email must be empty or a single email address."
  }
}

variable "alert_action_group_short_name" {
  description = "Short name of the action group. Azure caps this at 12 characters and uses it as the SMS and email sender label."
  type        = string
  default     = "CNAAlerts"
  nullable    = false

  validation {
    condition     = length(var.alert_action_group_short_name) > 0 && length(var.alert_action_group_short_name) <= 12
    error_message = "alert_action_group_short_name must be 1 to 12 characters."
  }
}

variable "alert_target_postgres_server_id" {
  description = "Resource ID of the PostgreSQL flexible server the database alerts are scoped to. Null skips all three. The workload roots pass module.database.server_id; a root that never passes it silently loses the alerts, which is the defect AWS ARCH-08 found."
  type        = string
  default     = null
}

variable "alert_target_frontdoor_profile_id" {
  description = "Resource ID of the Front Door profile the edge alerts are scoped to. Null skips both. The workload roots pass module.security.frontdoor_profile_id."
  type        = string
  default     = null
}

variable "alert_target_container_app_web_id" {
  description = "Resource ID of the web container app whose restart count is alerted on. Null skips that alert. The workload roots pass module.compute.web_id."
  type        = string
  default     = null
}

variable "alert_target_container_app_api_id" {
  description = "Resource ID of the api container app whose restart count is alerted on. Null skips that alert. The workload roots pass module.compute.api_id."
  type        = string
  default     = null
}

variable "alert_postgres_cpu_threshold_percent" {
  description = "cpu_percent above which the database CPU alert fires."
  type        = number
  default     = 85
  nullable    = false
}

variable "alert_postgres_storage_threshold_percent" {
  description = "storage_percent above which the database storage alert fires."
  type        = number
  default     = 85
  nullable    = false
}

variable "alert_frontdoor_5xx_threshold_percent" {
  description = "Percentage5XX above which the Front Door error-rate alert fires."
  type        = number
  default     = 5
  nullable    = false
}

variable "alert_frontdoor_origin_health_threshold_percent" {
  description = "OriginHealthPercentage below which the Front Door origin-health alert fires."
  type        = number
  default     = 90
  nullable    = false
}

variable "alert_container_app_restart_threshold" {
  description = "Lifetime RestartCount above which a container app restart alert fires. RestartCount is cumulative per replica and the alert aggregates it with Maximum, so this reads as 'a replica has restarted more than N times since it was created', not 'N restarts in the window'. Above zero so that a single replica recycle is not an alert; the alert clears when Container Apps replaces the replica rather than on a timer."
  type        = number
  default     = 3
  nullable    = false
}
