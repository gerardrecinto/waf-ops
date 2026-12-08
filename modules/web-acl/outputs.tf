output "web_acl_arn" {
  value = aws_wafv2_web_acl.this.arn
}

output "web_acl_id" {
  value = aws_wafv2_web_acl.this.id
}

output "log_group_name" {
  value = var.log_destination_arn == null ? aws_cloudwatch_log_group.waf[0].name : null
}

# What mode every rule is in, for audit output and for wafctl lint.
output "rule_modes" {
  value = merge(
    { for k, m in local.managed : k => m.mode },
    { for k, r in var.rate_limits : k => r.mode },
  )
}
