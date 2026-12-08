locals {
  logging = var.log_destination_arn == null ? {} : {
    loggingConfiguration = {
      logDestinationConfigs = [var.log_destination_arn]
      redactedFields = [
        { redactedFieldType = "SingleHeader", redactedFieldValue = "authorization" },
        { redactedFieldType = "SingleHeader", redactedFieldValue = "cookie" },
      ]
    }
  }

  service_data = merge({
    type = "WAFV2"
    preProcessRuleGroups = [for g in var.managed_rule_groups : {
      ruleGroupArn               = null
      overrideAction             = { type = g.mode == "count" ? "COUNT" : "NONE" }
      managedRuleGroupIdentifier = { vendorName = g.vendor, managedRuleGroupName = g.name }
      ruleGroupType              = "ManagedRuleGroup"
      excludeRules               = []
      sampledRequestsEnabled     = true
    }]
    postProcessRuleGroups                   = []
    defaultAction                           = { type = "ALLOW" }
    overrideCustomerWebACLAssociation       = var.override_existing_association
    sampledRequestsEnabledForDefaultActions = true
  }, local.logging)
}

resource "aws_fms_admin_account" "this" {
  count      = var.admin_account_id == null ? 0 : 1
  account_id = var.admin_account_id
}

resource "aws_fms_policy" "waf_baseline" {
  name                        = var.name
  remediation_enabled         = var.remediation_enabled
  exclude_resource_tags       = false
  resource_type_list          = var.resource_types
  resource_tags               = var.resource_tags
  delete_all_policy_resources = false

  dynamic "include_map" {
    for_each = length(var.include_org_units) > 0 ? [1] : []
    content {
      orgunit = var.include_org_units
    }
  }

  dynamic "exclude_map" {
    for_each = length(var.exclude_account_ids) > 0 ? [1] : []
    content {
      account = var.exclude_account_ids
    }
  }

  security_service_policy_data {
    type                 = "WAFV2"
    managed_service_data = jsonencode(local.service_data)
  }

  depends_on = [aws_fms_admin_account.this]
}
