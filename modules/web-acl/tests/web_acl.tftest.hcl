mock_provider "aws" {
  mock_resource "aws_wafv2_web_acl" {
    defaults = {
      arn = "arn:aws:wafv2:us-west-2:111111111111:regional/webacl/edge/11111111-1111-1111-1111-111111111111"
    }
  }
  mock_resource "aws_wafv2_ip_set" {
    defaults = {
      arn = "arn:aws:wafv2:us-west-2:111111111111:regional/ipset/edge-blocked/22222222-2222-2222-2222-222222222222"
    }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = {
      arn = "arn:aws:logs:us-west-2:111111111111:log-group:aws-waf-logs-edge"
    }
  }
}

variables {
  name = "edge"
}

run "count_mode_uses_count_override" {
  command = plan
  variables {
    managed_rule_groups = {
      AWSManagedRulesCommonRuleSet = { priority = 10, mode = "count" }
    }
  }
  assert {
    condition     = length([for r in aws_wafv2_web_acl.this.rule : r if r.name == "AWSManagedRulesCommonRuleSet" && length(r.override_action[0].count) == 1]) == 1
    error_message = "count mode must set override_action count"
  }
}

run "block_mode_uses_none_override" {
  command = plan
  variables {
    managed_rule_groups = {
      AWSManagedRulesSQLiRuleSet = { priority = 20, mode = "block" }
    }
  }
  assert {
    condition     = length([for r in aws_wafv2_web_acl.this.rule : r if r.name == "AWSManagedRulesSQLiRuleSet" && length(r.override_action[0].none) == 1]) == 1
    error_message = "block mode must set override_action none"
  }
}

run "duplicate_priorities_rejected" {
  command = plan
  variables {
    managed_rule_groups = {
      AWSManagedRulesCommonRuleSet = { priority = 10, mode = "count" }
    }
    rate_limits = {
      api = { priority = 10, limit = 1000, mode = "count" }
    }
  }
  expect_failures = [aws_wafv2_web_acl.this]
}

run "bad_mode_rejected" {
  command = plan
  variables {
    managed_rule_groups = {
      AWSManagedRulesCommonRuleSet = { priority = 10, mode = "monitor" }
    }
  }
  expect_failures = [var.managed_rule_groups]
}

run "bot_atp_acfp_add_three_rules" {
  command = plan
  variables {
    bot_control = { enabled = true, inspection_level = "TARGETED", uri_prefix = "/api" }
    atp         = { enabled = true }
    acfp        = { enabled = true }
  }
  assert {
    condition     = length(aws_wafv2_web_acl.this.rule) == 3
    error_message = "expected Bot Control, ATP and ACFP rules"
  }
}

run "rate_limit_window_validated" {
  command = plan
  variables {
    rate_limits = {
      api = { priority = 5, limit = 100, window_seconds = 45, mode = "count" }
    }
  }
  expect_failures = [var.rate_limits]
}

run "bad_cidr_rejected" {
  command = plan
  variables {
    blocked_cidrs = ["not-a-cidr"]
  }
  expect_failures = [var.blocked_cidrs]
}

run "default_logging_creates_waf_named_group" {
  command = plan
  assert {
    condition     = aws_cloudwatch_log_group.waf[0].name == "aws-waf-logs-edge"
    error_message = "log group must start with aws-waf-logs-"
  }
}

run "external_destination_skips_log_group" {
  command = plan
  variables {
    log_destination_arn = "arn:aws:firehose:us-west-2:111111111111:deliverystream/aws-waf-logs-splunk"
  }
  assert {
    condition     = length(aws_cloudwatch_log_group.waf) == 0
    error_message = "no log group when a destination is supplied"
  }
}
