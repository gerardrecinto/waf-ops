variable "name" {
  type        = string
  description = "Web ACL name. Also the CloudWatch metric prefix and log group suffix."
}

variable "scope" {
  type    = string
  default = "REGIONAL"
  validation {
    condition     = contains(["REGIONAL", "CLOUDFRONT"], var.scope)
    error_message = "scope must be REGIONAL or CLOUDFRONT."
  }
}

variable "default_action" {
  type    = string
  default = "allow"
  validation {
    condition     = contains(["allow", "block"], var.default_action)
    error_message = "default_action must be allow or block."
  }
}

# mode is the count to block switch. New rules start in count, get promoted after the
# traffic analysis in wafctl says they are safe, and go back to count on rollback.
variable "managed_rule_groups" {
  type = map(object({
    priority              = number
    mode                  = string
    vendor                = optional(string, "AWS")
    action_overrides      = optional(map(string), {})
    scope_down_uri_prefix = optional(string)
  }))
  default = {}
  validation {
    condition     = alltrue([for g in var.managed_rule_groups : contains(["count", "block"], g.mode)])
    error_message = "managed_rule_groups mode must be count or block."
  }
  validation {
    condition = alltrue([
      for g in var.managed_rule_groups : alltrue([for a in values(g.action_overrides) : contains(["count", "allow", "block"], a)])
    ])
    error_message = "action_overrides values must be count, allow or block."
  }
}

variable "rate_limits" {
  type = map(object({
    priority       = number
    limit          = number
    window_seconds = optional(number, 300)
    mode           = string
    uri_prefix     = optional(string)
  }))
  default = {}
  validation {
    condition     = alltrue([for r in var.rate_limits : contains(["count", "block"], r.mode)])
    error_message = "rate_limits mode must be count or block."
  }
  validation {
    condition     = alltrue([for r in var.rate_limits : contains([60, 120, 300, 600], r.window_seconds)])
    error_message = "window_seconds must be 60, 120, 300 or 600."
  }
}

variable "blocked_cidrs" {
  type        = list(string)
  default     = []
  description = "IPv4 CIDRs to block outright. Emergency changes land here first."
  validation {
    condition     = alltrue([for c in var.blocked_cidrs : can(cidrnetmask(c))])
    error_message = "blocked_cidrs must be valid IPv4 CIDRs."
  }
}

variable "blocked_cidrs_priority" {
  type    = number
  default = 1
}

variable "bot_control" {
  type = object({
    enabled          = optional(bool, false)
    priority         = optional(number, 50)
    inspection_level = optional(string, "COMMON")
    mode             = optional(string, "count")
    uri_prefix       = optional(string)
  })
  default     = {}
  description = "AWS WAF Bot Control. TARGETED adds token and behavior checks and costs more, so scope it to a path."
  validation {
    condition     = contains(["COMMON", "TARGETED"], var.bot_control.inspection_level) && contains(["count", "block"], var.bot_control.mode)
    error_message = "bot_control: inspection_level COMMON or TARGETED, mode count or block."
  }
}

variable "atp" {
  type = object({
    enabled        = optional(bool, false)
    priority       = optional(number, 60)
    mode           = optional(string, "count")
    login_path     = optional(string, "/login")
    username_field = optional(string, "/username")
    password_field = optional(string, "/password")
  })
  default     = {}
  description = "Account Takeover Prevention. Inspects the login path only."
  validation {
    condition     = contains(["count", "block"], var.atp.mode)
    error_message = "atp mode must be count or block."
  }
}

variable "acfp" {
  type = object({
    enabled                = optional(bool, false)
    priority               = optional(number, 70)
    mode                   = optional(string, "count")
    creation_path          = optional(string, "/api/accounts")
    registration_page_path = optional(string, "/signup")
    username_field         = optional(string, "/username")
    password_field         = optional(string, "/password")
    email_field            = optional(string, "/email")
  })
  default     = {}
  description = "Account Creation Fraud Prevention. Inspects the sign-up path only."
  validation {
    condition     = contains(["count", "block"], var.acfp.mode)
    error_message = "acfp mode must be count or block."
  }
}

variable "log_destination_arn" {
  type        = string
  default     = null
  description = "Existing log destination (Firehose to Splunk, S3, or CloudWatch log group). Null creates a CloudWatch log group."
}

variable "log_retention_days" {
  type    = number
  default = 90
}

variable "log_keep_actions" {
  type        = list(string)
  default     = []
  description = "Empty logs every request. wafctl needs the allowed traffic as a denominator, so only trim this to cut cost once the gate no longer needs it."
}

variable "association_arns" {
  type        = list(string)
  default     = []
  description = "ALB or API Gateway stage ARNs. REGIONAL scope only."
}

variable "tags" {
  type    = map(string)
  default = {}
}
