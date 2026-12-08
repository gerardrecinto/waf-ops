data "aws_region" "current" {}

resource "aws_guardduty_detector" "this" {
  count  = var.enable_guardduty ? 1 : 0
  enable = true
  tags   = var.tags
}

resource "aws_securityhub_account" "this" {
  count = var.enable_security_hub ? 1 : 0
}

resource "aws_securityhub_standards_subscription" "foundational" {
  count         = var.enable_security_hub ? 1 : 0
  standards_arn = "arn:aws:securityhub:${data.aws_region.current.name}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.this]
}

resource "aws_config_config_rule" "alb_waf_enabled" {
  count = var.config_rules ? 1 : 0
  name  = "alb-waf-enabled"
  source {
    owner             = "AWS"
    source_identifier = "ALB_WAF_ENABLED"
  }
}

resource "aws_config_config_rule" "wafv2_logging_enabled" {
  count = var.config_rules ? 1 : 0
  name  = "wafv2-logging-enabled"
  source {
    owner             = "AWS"
    source_identifier = "WAFV2_LOGGING_ENABLED"
  }
}

resource "aws_shield_protection" "this" {
  for_each     = var.shield_protected_resources
  name         = each.key
  resource_arn = each.value
  tags         = var.tags
}
