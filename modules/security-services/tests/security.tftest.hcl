mock_provider "aws" {
  mock_data "aws_region" {
    defaults = {
      name = "us-west-2"
    }
  }
}

run "defaults_enable_detection_and_config_rules" {
  command = plan
  assert {
    condition     = length(aws_guardduty_detector.this) == 1 && length(aws_securityhub_account.this) == 1 && length(aws_config_config_rule.alb_waf_enabled) == 1 && length(aws_config_config_rule.wafv2_logging_enabled) == 1
    error_message = "GuardDuty, Security Hub and both Config rules should be on by default"
  }
}

run "shield_protects_each_resource" {
  command = plan
  variables {
    shield_protected_resources = {
      public-alb = "arn:aws:elasticloadbalancing:us-west-2:111111111111:loadbalancer/app/public/abc"
    }
  }
  assert {
    condition     = length(aws_shield_protection.this) == 1
    error_message = "one Shield protection per resource"
  }
}

run "everything_can_be_off" {
  command = plan
  variables {
    enable_guardduty    = false
    enable_security_hub = false
    config_rules        = false
  }
  assert {
    condition     = length(aws_guardduty_detector.this) == 0 && length(aws_securityhub_account.this) == 0
    error_message = "switches must turn services off"
  }
}
