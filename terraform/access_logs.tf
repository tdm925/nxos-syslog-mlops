# API Gateway access log: one JSON line per request — who (API key id), what (method + path),
# result (status, latency). No request or response bodies and no client IP: the logs and configs
# that colleagues paste never reach this log.

resource "aws_cloudwatch_log_group" "api_access" {
  name              = "/aws/apigateway/${local.name}-access"
  retention_in_days = 90
}

# API Gateway writes to CloudWatch Logs through one role per account and region ("account settings").
# Internal stack only: the setting is one per account and region, the public stack uses it too.
resource "aws_iam_role" "apigw_cloudwatch" {
  count = local.internal ? 1 : 0
  name  = "${local.name}-apigw-cloudwatch"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "apigateway.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "apigw_cloudwatch" {
  count      = local.internal ? 1 : 0
  role       = aws_iam_role.apigw_cloudwatch[0].name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonAPIGatewayPushToCloudWatchLogs"
}

resource "aws_api_gateway_account" "this" {
  count               = local.internal ? 1 : 0
  cloudwatch_role_arn = aws_iam_role.apigw_cloudwatch[0].arn
  depends_on          = [aws_iam_role_policy_attachment.apigw_cloudwatch]
}

# Saved query in CloudWatch Logs Insights: requests per user and kind over the chosen time range.
resource "aws_cloudwatch_query_definition" "usage_by_user" {
  name            = "${local.name}/usage-by-user"
  log_group_names = [aws_cloudwatch_log_group.api_access.name]
  query_string    = <<-EOT
    filter method = "POST"
    | stats count(*) as requests by apiKeyId, path
    | sort apiKeyId, requests desc
  EOT
}

# Key id -> user name, to read the query result (ids and names are not secrets; key values are).
output "api_key_ids" {
  value = { for k, v in aws_api_gateway_api_key.user : v.id => k }
}

# --- POST /check: same endpoint as /match, used by the Security & config checks page ---
# A separate path only so that the access log tells log explanations and config checks apart
# (the log has no request bodies). /match still accepts "mode": "upgrade".
resource "aws_api_gateway_resource" "check" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  parent_id   = aws_api_gateway_rest_api.this.root_resource_id
  path_part   = "check"
}

resource "aws_api_gateway_method" "check_post" {
  rest_api_id      = aws_api_gateway_rest_api.this.id
  resource_id      = aws_api_gateway_resource.check.id
  http_method      = "POST"
  authorization    = "NONE"
  api_key_required = local.internal
}

resource "aws_api_gateway_integration" "check_post" {
  rest_api_id             = aws_api_gateway_rest_api.this.id
  resource_id             = aws_api_gateway_resource.check.id
  http_method             = aws_api_gateway_method.check_post.http_method
  type                    = "AWS"
  integration_http_method = "POST"
  uri                     = aws_api_gateway_integration.match_post.uri
  credentials             = aws_iam_role.apigw.arn
  request_parameters      = aws_api_gateway_integration.match_post.request_parameters
  passthrough_behavior    = "WHEN_NO_TEMPLATES"
  timeout_milliseconds    = 29000
}

locals {
  check_statuses = { ok = { code = "200", pattern = null }, bad_request = { code = "400", pattern = "4\\d{2}" }, error = { code = "502", pattern = "5\\d{2}" } }
}

resource "aws_api_gateway_method_response" "check" {
  for_each    = local.check_statuses
  rest_api_id = aws_api_gateway_rest_api.this.id
  resource_id = aws_api_gateway_resource.check.id
  http_method = aws_api_gateway_method.check_post.http_method
  status_code = each.value.code
}

resource "aws_api_gateway_integration_response" "check" {
  for_each          = local.check_statuses
  rest_api_id       = aws_api_gateway_rest_api.this.id
  resource_id       = aws_api_gateway_resource.check.id
  http_method       = aws_api_gateway_method.check_post.http_method
  status_code       = aws_api_gateway_method_response.check[each.key].status_code
  selection_pattern = each.value.pattern
  depends_on        = [aws_api_gateway_integration.check_post]
}

# count was added to these when the public edition appeared: keep the internal objects, only rename
moved {
  from = aws_iam_role.apigw_cloudwatch
  to   = aws_iam_role.apigw_cloudwatch[0]
}
moved {
  from = aws_iam_role_policy_attachment.apigw_cloudwatch
  to   = aws_iam_role_policy_attachment.apigw_cloudwatch[0]
}
moved {
  from = aws_api_gateway_account.this
  to   = aws_api_gateway_account.this[0]
}
moved {
  from = aws_api_gateway_usage_plan.colleagues
  to   = aws_api_gateway_usage_plan.colleagues[0]
}
