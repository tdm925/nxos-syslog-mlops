# ---------- Public API for colleagues: API Gateway (REST) -> SageMaker runtime ----------
# No Lambda: API Gateway calls InvokeEndpoint itself, using the role below.
# Access: one API key per user (x-api-key header) + usage plan limits.
# Request bodies are not logged anywhere (no execution/access logging on the stage).

variable "api_users" {
  description = "One API key is created per name"
  type        = list(string)
  default     = ["dmitry", "colleague1", "colleague2"]
}

variable "api_rate_limit" {
  description = "Steady requests per second, per API key"
  type        = number
  default     = 2
}

variable "api_daily_quota" {
  description = "Requests per day, per API key"
  type        = number
  default     = 500
}

# --- role that API Gateway assumes to call the endpoint ---
data "aws_iam_policy_document" "apigw_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["apigateway.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "apigw" {
  name               = "${local.name}-apigw-invoke"
  assume_role_policy = data.aws_iam_policy_document.apigw_assume.json
}

resource "aws_iam_role_policy" "apigw" {
  role = aws_iam_role.apigw.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "sagemaker:InvokeEndpoint"
      Resource = aws_sagemaker_endpoint.this.arn
    }]
  })
}

# --- API: POST /match ---
resource "aws_api_gateway_rest_api" "this" {
  name = "${local.name}-api"
  endpoint_configuration {
    types = ["REGIONAL"]
  }
}

resource "aws_api_gateway_resource" "match" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  parent_id   = aws_api_gateway_rest_api.this.root_resource_id
  path_part   = "match"
}

resource "aws_api_gateway_method" "match_post" {
  rest_api_id      = aws_api_gateway_rest_api.this.id
  resource_id      = aws_api_gateway_resource.match.id
  http_method      = "POST"
  authorization    = "NONE"
  api_key_required = true
}

resource "aws_api_gateway_integration" "match_post" {
  rest_api_id             = aws_api_gateway_rest_api.this.id
  resource_id             = aws_api_gateway_resource.match.id
  http_method             = aws_api_gateway_method.match_post.http_method
  type                    = "AWS"
  integration_http_method = "POST"
  # The double slash after "path" is required for the SageMaker runtime integration.
  uri         = "arn:aws:apigateway:${var.region}:runtime.sagemaker:path//endpoints/${aws_sagemaker_endpoint.this.name}/invocations"
  credentials = aws_iam_role.apigw.arn
  request_parameters = {
    "integration.request.header.Content-Type" = "'application/json'"
    "integration.request.header.Accept"       = "'application/json'"
  }
  passthrough_behavior = "WHEN_NO_TEMPLATES"
  timeout_milliseconds = 29000 # serverless cold start can take 10-20 s
}

resource "aws_api_gateway_method_response" "ok" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  resource_id = aws_api_gateway_resource.match.id
  http_method = aws_api_gateway_method.match_post.http_method
  status_code = "200"
}

resource "aws_api_gateway_method_response" "bad_request" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  resource_id = aws_api_gateway_resource.match.id
  http_method = aws_api_gateway_method.match_post.http_method
  status_code = "400"
}

resource "aws_api_gateway_method_response" "error" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  resource_id = aws_api_gateway_resource.match.id
  http_method = aws_api_gateway_method.match_post.http_method
  status_code = "502"
}

resource "aws_api_gateway_integration_response" "ok" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  resource_id = aws_api_gateway_resource.match.id
  http_method = aws_api_gateway_method.match_post.http_method
  status_code = aws_api_gateway_method_response.ok.status_code
  depends_on  = [aws_api_gateway_integration.match_post]
}

resource "aws_api_gateway_integration_response" "bad_request" {
  rest_api_id       = aws_api_gateway_rest_api.this.id
  resource_id       = aws_api_gateway_resource.match.id
  http_method       = aws_api_gateway_method.match_post.http_method
  status_code       = aws_api_gateway_method_response.bad_request.status_code
  selection_pattern = "4\\d{2}"
  depends_on        = [aws_api_gateway_integration.match_post]
}

resource "aws_api_gateway_integration_response" "error" {
  rest_api_id       = aws_api_gateway_rest_api.this.id
  resource_id       = aws_api_gateway_resource.match.id
  http_method       = aws_api_gateway_method.match_post.http_method
  status_code       = aws_api_gateway_method_response.error.status_code
  selection_pattern = "5\\d{2}"
  depends_on        = [aws_api_gateway_integration.match_post]
}

# --- deployment + stage ---
resource "aws_api_gateway_deployment" "this" {
  rest_api_id = aws_api_gateway_rest_api.this.id

  triggers = {
    redeploy = sha1(jsonencode([
      aws_api_gateway_resource.match,
      aws_api_gateway_method.match_post,
      aws_api_gateway_integration.match_post,
      aws_api_gateway_integration_response.ok,
      aws_api_gateway_integration_response.bad_request,
      aws_api_gateway_integration_response.error,
      aws_api_gateway_method.page_get,
      aws_api_gateway_integration.page_get,
      aws_api_gateway_integration_response.page_get,
    ]))
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_api_gateway_stage" "v1" {
  rest_api_id   = aws_api_gateway_rest_api.this.id
  deployment_id = aws_api_gateway_deployment.this.id
  stage_name    = "v1"
}

# --- keys + limits ---
resource "aws_api_gateway_usage_plan" "colleagues" {
  name = "${local.name}-colleagues"

  api_stages {
    api_id = aws_api_gateway_rest_api.this.id
    stage  = aws_api_gateway_stage.v1.stage_name
  }

  throttle_settings {
    rate_limit  = var.api_rate_limit
    burst_limit = var.api_rate_limit * 2
  }

  quota_settings {
    limit  = var.api_daily_quota
    period = "DAY"
  }
}

resource "aws_api_gateway_api_key" "user" {
  for_each = toset(var.api_users)
  name     = "${local.name}-${each.key}"
}

resource "aws_api_gateway_usage_plan_key" "user" {
  for_each      = aws_api_gateway_api_key.user
  key_id        = each.value.id
  key_type      = "API_KEY"
  usage_plan_id = aws_api_gateway_usage_plan.colleagues.id
}

output "api_url" {
  value = "${aws_api_gateway_stage.v1.invoke_url}/match"
}

output "api_keys" {
  description = "Read with: terraform output -json api_keys"
  value       = { for k, v in aws_api_gateway_api_key.user : k => v.value }
  sensitive   = true
}
