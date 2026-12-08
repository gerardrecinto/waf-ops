output "policy_id" {
  value = aws_fms_policy.waf_baseline.id
}

output "remediation_enabled" {
  value = var.remediation_enabled
}
