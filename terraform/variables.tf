variable "region" {
  type    = string
  default = "eu-north-1"
}

variable "aws_profile" {
  description = "AWS CLI profile of the member account used for labs"
  type        = string
  default     = null
}

variable "model_version" {
  description = "Version label of the artifact in build/model.tar.gz (same value as --version of package_model.py)"
  type        = string
}

variable "sklearn_image_tag" {
  description = "Tag of the SageMaker prebuilt scikit-learn image"
  type        = string
  default     = "1.4-2-cpu-py3"
}

variable "serverless_memory_mb" {
  type    = number
  default = 2048
}

variable "serverless_max_concurrency" {
  type    = number
  default = 2
}

variable "budget_limit_usd" {
  type    = string
  default = "5"
}

variable "budget_email" {
  description = "Where AWS Budgets sends alerts"
  type        = string
  sensitive   = true # hidden in plan output: CI logs of a public repo are public
}

variable "edition" {
  description = <<-EOT
    internal = colleagues' service (API keys, full Cisco reference texts).
    public   = open site: no API key, Cisco reference texts replaced by links, WAF rate limit per IP.
    Each edition has its own Terraform state (backend key) and its own resources (name prefix).
  EOT
  type    = string
  default = "internal"
  validation {
    condition     = contains(["internal", "public"], var.edition)
    error_message = "edition must be internal or public."
  }
}

variable "public_rate_per_ip" {
  description = "Public edition: requests per IP in any 5 minutes before WAF blocks it (minimum 10)"
  type        = number
  default     = 100
}

variable "public_domain" {
  description = "Short address for the public edition, e.g. ariadna.morethan.cloud. Empty = no custom domain."
  type        = string
  default     = ""
}

variable "public_domain_ready" {
  description = "Phase 2: set to true once the certificate's validation CNAME is in DNS (OVH) and ACM shows Issued."
  type        = bool
  default     = false
}
