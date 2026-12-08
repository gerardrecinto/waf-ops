mock_provider "aws" {}

variables {
  name = "waf-baseline"
  managed_rule_groups = [
    { name = "AWSManagedRulesCommonRuleSet", mode = "count" },
    { name = "AWSManagedRulesSQLiRuleSet", mode = "block" },
  ]
}

run "report_only_by_default" {
  command = plan
  assert {
    condition     = aws_fms_policy.waf_baseline.remediation_enabled == false
    error_message = "baseline must start report-only"
  }
}

run "count_and_block_map_to_fms_override" {
  command = plan
  assert {
    condition     = local.service_data.preProcessRuleGroups[0].overrideAction.type == "COUNT" && local.service_data.preProcessRuleGroups[1].overrideAction.type == "NONE"
    error_message = "count must be COUNT and block must be NONE"
  }
}

run "does_not_replace_app_team_acls_by_default" {
  command = plan
  assert {
    condition     = local.service_data.overrideCustomerWebACLAssociation == false
    error_message = "must not override existing associations by default"
  }
}

run "admin_account_only_when_set" {
  command = plan
  assert {
    condition     = length(aws_fms_admin_account.this) == 0
    error_message = "no admin account resource without admin_account_id"
  }
}

run "bad_mode_rejected" {
  command = plan
  variables {
    managed_rule_groups = [{ name = "X", mode = "monitor" }]
  }
  expect_failures = [var.managed_rule_groups]
}
