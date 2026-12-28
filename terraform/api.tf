# ---------- Public API for colleagues: API Gateway (REST) -> SageMaker runtime ----------
# No Lambda: API Gateway calls InvokeEndpoint itself, using the role below.
# Access: one API key per user (x-api-key header) + usage plan limits.
# Request bodies are not logged anywhere: the stage has an access log (who, which path, status),
# no execution logging (access_logs.tf).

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
  # gzip for clients that ask for it (every browser does): the 44 KB page becomes ~10 KB.
  # Smaller responses load faster everywhere and pass networks that stall long transfers.
  minimum_compression_size = 1024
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
  api_key_required = local.internal # public edition: open, limited by WAF (public.tf)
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

  # Hash only the API settings, not whole resources: whole resources contain attributes that
  # become "known after apply" when the endpoint changes, which forced a needless redeploy.
  triggers = {
    redeploy = sha1(jsonencode([
      aws_api_gateway_rest_api.this.minimum_compression_size,
      aws_api_gateway_resource.match.path_part,
      aws_api_gateway_method.match_post.api_key_required,
      aws_api_gateway_integration.match_post.uri,
      aws_api_gateway_integration.match_post.request_parameters,
      aws_api_gateway_integration.match_post.timeout_milliseconds,
      aws_api_gateway_integration_response.bad_request.selection_pattern,
      aws_api_gateway_integration_response.error.selection_pattern,
      aws_api_gateway_integration.page_get.uri,
      aws_api_gateway_integration_response.page_get.response_parameters,
      aws_api_gateway_resource.upgrade.path_part,
      aws_api_gateway_integration.upgrade_get.uri,
      aws_api_gateway_integration_response.upgrade_get.response_parameters,
      aws_api_gateway_resource.feedback.path_part,
      aws_api_gateway_method.feedback_post.api_key_required,
      aws_api_gateway_model.feedback.schema,
      aws_api_gateway_integration.feedback_post.uri,
      aws_api_gateway_integration.feedback_post.request_templates,
      aws_api_gateway_integration_response.feedback_ok.response_templates,
      aws_api_gateway_integration_response.feedback_error.selection_pattern,
      aws_api_gateway_resource.check.path_part,
      aws_api_gateway_method.check_post.api_key_required,
      aws_api_gateway_integration.check_post.uri,
      # from the local, not the resources: the provider stores a null selection_pattern as "" after
      # create, which changed this hash during apply ("Provider produced inconsistent final plan")
      [for k in keys(aws_api_gateway_integration_response.check) : local.check_statuses[k].pattern],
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

  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.api_access.arn
    format = jsonencode({
      requestId = "$context.requestId"
      time      = "$context.requestTime"
      apiKeyId  = "$context.identity.apiKeyId"
      method    = "$context.httpMethod"
      path      = "$context.resourcePath"
      status    = "$context.status"
      latencyMs = "$context.responseLatency"
      bytesOut  = "$context.responseLength"
    })
  }
  depends_on = [aws_api_gateway_account.this]
}

# --- keys + limits ---
resource "aws_api_gateway_usage_plan" "colleagues" {
  count = local.internal ? 1 : 0
  name  = "${local.name}-colleagues"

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
  for_each = local.internal ? toset(var.api_users) : toset([])
  name     = "${local.name}-${each.key}"
}

resource "aws_api_gateway_usage_plan_key" "user" {
  for_each      = aws_api_gateway_api_key.user
  key_id        = each.value.id
  key_type      = "API_KEY"
  usage_plan_id = aws_api_gateway_usage_plan.colleagues[0].id
}

output "api_url" {
  value = "${aws_api_gateway_stage.v1.invoke_url}/match"
}

output "api_keys" {
  description = "Read with: terraform output -json api_keys"
  value       = { for k, v in aws_api_gateway_api_key.user : k => v.value }
  sensitive   = true
}
