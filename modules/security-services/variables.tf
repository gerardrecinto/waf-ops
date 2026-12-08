variable "enable_guardduty" {
  type    = bool
  default = true
}

variable "enable_security_hub" {
  type    = bool
  default = true
}

variable "config_rules" {
  type        = bool
  default     = true
  description = "Config rules that flag ALBs without a Web ACL and Web ACLs without logging. Needs a Config recorder in the account."
}

variable "shield_protected_resources" {
  type        = map(string)
  default     = {}
  description = "name to ARN of resources to protect with Shield Advanced. The account needs the Shield Advanced subscription first."
}

variable "tags" {
  type    = map(string)
  default = {}
}
