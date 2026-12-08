terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.40, < 6.0"
    }
  }
}

variable "region" {
  type    = string
  default = "us-west-2"
}

variable "association_arns" {
  type        = list(string)
  default     = []
  description = "ALB or API Gateway stage ARNs to protect."
}

provider "aws" {
  region = var.region
}

# rollout.json is the only file people edit. wafctl promote and rollback change it in a PR.
locals {
  r = jsondecode(file("${path.module}/rollout.json"))
}

module "web_acl" {
  source = "../../modules/web-acl"

  name                = local.r.web_acl
  managed_rule_groups = local.r.managed_rule_groups
  rate_limits         = local.r.rate_limits
  bot_control         = local.r.bot_control
  atp                 = local.r.atp
  acfp                = local.r.acfp
  association_arns    = var.association_arns
}

output "rule_modes" {
  value = module.web_acl.rule_modes
}
