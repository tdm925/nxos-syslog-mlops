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
