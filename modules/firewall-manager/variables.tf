variable "name" {
  type = string
}

variable "admin_account_id" {
  type        = string
  default     = null
  description = "Delegated Firewall Manager administrator. Set only when running in the organization management account."
}

variable "managed_rule_groups" {
  type = list(object({
    name   = string
    vendor = optional(string, "AWS")
    mode   = string
  }))
  default     = []
  description = "Baseline groups pushed to every in-scope account, evaluated in list order. Bot Control, ATP and ACFP stay per application."
  validation {
    condition     = alltrue([for g in var.managed_rule_groups : contains(["count", "block"], g.mode)])
    error_message = "mode must be count or block."
  }
}

variable "remediation_enabled" {
  type        = bool
  default     = false
  description = "false only reports non-compliant resources. Turn on after the baseline has run in count and the report is clean."
}

variable "resource_types" {
  type    = list(string)
  default = ["AWS::ElasticLoadBalancingV2::LoadBalancer", "AWS::ApiGateway::Stage"]
}

variable "include_org_units" {
  type        = list(string)
  default     = []
  description = "OU ids in scope. Empty means every account in the organization."
}

variable "exclude_account_ids" {
  type    = list(string)
  default = []
}

variable "resource_tags" {
  type        = map(string)
  default     = {}
  description = "Only resources with these tags are in scope."
}

variable "override_existing_association" {
  type        = bool
  default     = false
  description = "false leaves an application team's own Web ACL in place and adds the baseline around it."
}

variable "log_destination_arn" {
  type        = string
  default     = null
  description = "Firehose or S3 destination for the baseline ACL logs."
}
