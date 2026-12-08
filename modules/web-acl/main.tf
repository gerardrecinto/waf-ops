locals {
  managed = merge(
    { for k, g in var.managed_rule_groups : k => {
      priority   = g.priority, mode = g.mode, vendor = g.vendor, overrides = g.action_overrides
      uri_prefix = g.scope_down_uri_prefix, kind = "plain"
    } },
    var.bot_control.enabled ? { AWSManagedRulesBotControlRuleSet = {
      priority   = var.bot_control.priority, mode = var.bot_control.mode, vendor = "AWS", overrides = {}
      uri_prefix = var.bot_control.uri_prefix, kind = "bot"
    } } : {},
    var.atp.enabled ? { AWSManagedRulesATPRuleSet = {
      priority   = var.atp.priority, mode = var.atp.mode, vendor = "AWS", overrides = {}
      uri_prefix = null, kind = "atp"
    } } : {},
    var.acfp.enabled ? { AWSManagedRulesACFPRuleSet = {
      priority   = var.acfp.priority, mode = var.acfp.mode, vendor = "AWS", overrides = {}
      uri_prefix = null, kind = "acfp"
    } } : {},
  )

  all_priorities = concat(
    [for m in values(local.managed) : m.priority],
    [for r in values(var.rate_limits) : r.priority],
    length(var.blocked_cidrs) > 0 ? [var.blocked_cidrs_priority] : [],
  )

  log_arn = var.log_destination_arn != null ? var.log_destination_arn : aws_cloudwatch_log_group.waf[0].arn
}

resource "aws_wafv2_ip_set" "blocked" {
  count              = length(var.blocked_cidrs) > 0 ? 1 : 0
  name               = "${var.name}-blocked"
  scope              = var.scope
  ip_address_version = "IPV4"
  addresses          = var.blocked_cidrs
  tags               = var.tags
}

resource "aws_wafv2_web_acl" "this" {
  name  = var.name
  scope = var.scope
  tags  = var.tags

  default_action {
    dynamic "allow" {
      for_each = var.default_action == "allow" ? [1] : []
      content {}
    }
    dynamic "block" {
      for_each = var.default_action == "block" ? [1] : []
      content {}
    }
  }

  dynamic "rule" {
    for_each = length(var.blocked_cidrs) > 0 ? [1] : []
    content {
      name     = "blocked-cidrs"
      priority = var.blocked_cidrs_priority
      action {
        block {}
      }
      statement {
        ip_set_reference_statement {
          arn = aws_wafv2_ip_set.blocked[0].arn
        }
      }
      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = "${var.name}-blocked-cidrs"
        sampled_requests_enabled   = true
      }
    }
  }

  dynamic "rule" {
    for_each = local.managed
    content {
      name     = rule.key
      priority = rule.value.priority

      override_action {
        dynamic "none" {
          for_each = rule.value.mode == "block" ? [1] : []
          content {}
        }
        dynamic "count" {
          for_each = rule.value.mode == "count" ? [1] : []
          content {}
        }
      }

      statement {
        managed_rule_group_statement {
          name        = rule.key
          vendor_name = rule.value.vendor

          dynamic "rule_action_override" {
            for_each = rule.value.overrides
            content {
              name = rule_action_override.key
              action_to_use {
                dynamic "count" {
                  for_each = rule_action_override.value == "count" ? [1] : []
                  content {}
                }
                dynamic "allow" {
                  for_each = rule_action_override.value == "allow" ? [1] : []
                  content {}
                }
                dynamic "block" {
                  for_each = rule_action_override.value == "block" ? [1] : []
                  content {}
                }
              }
            }
          }

          dynamic "managed_rule_group_configs" {
            for_each = rule.value.kind == "bot" ? [1] : []
            content {
              aws_managed_rules_bot_control_rule_set {
                inspection_level = var.bot_control.inspection_level
              }
            }
          }

          dynamic "managed_rule_group_configs" {
            for_each = rule.value.kind == "atp" ? [1] : []
            content {
              aws_managed_rules_atp_rule_set {
                login_path = var.atp.login_path
                request_inspection {
                  payload_type = "JSON"
                  username_field {
                    identifier = var.atp.username_field
                  }
                  password_field {
                    identifier = var.atp.password_field
                  }
                }
              }
            }
          }

          dynamic "managed_rule_group_configs" {
            for_each = rule.value.kind == "acfp" ? [1] : []
            content {
              aws_managed_rules_acfp_rule_set {
                creation_path          = var.acfp.creation_path
                registration_page_path = var.acfp.registration_page_path
                request_inspection {
                  payload_type = "JSON"
                  username_field {
                    identifier = var.acfp.username_field
                  }
                  password_field {
                    identifier = var.acfp.password_field
                  }
                  email_field {
                    identifier = var.acfp.email_field
                  }
                }
              }
            }
          }

          dynamic "scope_down_statement" {
            for_each = rule.value.uri_prefix != null ? [1] : []
            content {
              byte_match_statement {
                search_string         = rule.value.uri_prefix
                positional_constraint = "STARTS_WITH"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
          }
        }
      }

      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = "${var.name}-${rule.key}"
        sampled_requests_enabled   = true
      }
    }
  }

  dynamic "rule" {
    for_each = var.rate_limits
    content {
      name     = rule.key
      priority = rule.value.priority

      action {
        dynamic "block" {
          for_each = rule.value.mode == "block" ? [1] : []
          content {}
        }
        dynamic "count" {
          for_each = rule.value.mode == "count" ? [1] : []
          content {}
        }
      }

      statement {
        rate_based_statement {
          limit                 = rule.value.limit
          aggregate_key_type    = "IP"
          evaluation_window_sec = rule.value.window_seconds

          dynamic "scope_down_statement" {
            for_each = rule.value.uri_prefix != null ? [1] : []
            content {
              byte_match_statement {
                search_string         = rule.value.uri_prefix
                positional_constraint = "STARTS_WITH"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
          }
        }
      }

      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = "${var.name}-${rule.key}"
        sampled_requests_enabled   = true
      }
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = var.name
    sampled_requests_enabled   = true
  }

  lifecycle {
    precondition {
      condition     = length(local.all_priorities) == length(distinct(local.all_priorities))
      error_message = "Rule priorities must be unique across managed groups, rate limits and the blocked-cidrs rule."
    }
  }
}

resource "aws_wafv2_web_acl_association" "this" {
  for_each     = var.scope == "REGIONAL" ? toset(var.association_arns) : toset([])
  resource_arn = each.value
  web_acl_arn  = aws_wafv2_web_acl.this.arn
}

# The log group name has to start with aws-waf-logs- or WAF refuses it.
resource "aws_cloudwatch_log_group" "waf" {
  count             = var.log_destination_arn == null ? 1 : 0
  name              = "aws-waf-logs-${var.name}"
  retention_in_days = var.log_retention_days
  tags              = var.tags
}

resource "aws_wafv2_web_acl_logging_configuration" "this" {
  resource_arn            = aws_wafv2_web_acl.this.arn
  log_destination_configs = [local.log_arn]

  redacted_fields {
    single_header {
      name = "authorization"
    }
  }
  redacted_fields {
    single_header {
      name = "cookie"
    }
  }

  dynamic "logging_filter" {
    for_each = length(var.log_keep_actions) > 0 ? [1] : []
    content {
      default_behavior = "DROP"
      filter {
        behavior    = "KEEP"
        requirement = "MEETS_ANY"
        dynamic "condition" {
          for_each = var.log_keep_actions
          content {
            action_condition {
              action = condition.value
            }
          }
        }
      }
    }
  }
}
