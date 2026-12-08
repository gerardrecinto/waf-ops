terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.40, < 6.0"
    }
  }
}

variable "admin_account_id" {
  type        = string
  description = "Security account that administers Firewall Manager."
}

variable "workload_org_units" {
  type        = list(string)
  description = "OU ids that get the WAF baseline."
}

variable "log_destination_arn" {
  type    = string
  default = null
}

# Organization management account: delegate Firewall Manager, then publish the baseline report-only.
provider "aws" {
  region = "us-east-1"
}

module "fms" {
  source = "../../modules/firewall-manager"

  name                = "waf-baseline"
  admin_account_id    = var.admin_account_id
  include_org_units   = var.workload_org_units
  log_destination_arn = var.log_destination_arn
  remediation_enabled = false

  managed_rule_groups = [
    { name = "AWSManagedRulesAmazonIpReputationList", mode = "count" },
    { name = "AWSManagedRulesCommonRuleSet", mode = "count" },
    { name = "AWSManagedRulesKnownBadInputsRuleSet", mode = "block" },
    { name = "AWSManagedRulesSQLiRuleSet", mode = "block" },
  ]
}

# Detection and posture in the same account.
module "security" {
  source = "../../modules/security-services"
}
