# ---------- Feedback from the pages: POST /v1/feedback -> one JSON object in a private S3 bucket ----------
# No Lambda: API Gateway checks the body against a JSON schema (request validator), wraps it with the time
# and the API key id in a mapping template, and writes it to S3 with its own role (AWS service integration).
# The schema allows only short fields (no log or config text), so feedback cannot carry customer data
# beyond a 500-character comment the page asks people to keep free of hostnames and addresses.

resource "aws_s3_bucket" "feedback" {
  bucket        = "${local.name}-feedback-${data.aws_caller_identity.current.account_id}"
  force_destroy = false # feedback is data: terraform destroy must not delete it silently
}

resource "aws_s3_bucket_public_access_block" "feedback" {
  bucket                  = aws_s3_bucket.feedback.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "feedback" {
  bucket = aws_s3_bucket.feedback.id
  rule {
    id     = "expire-after-a-year"
    status = "Enabled"
    filter {
      prefix = "feedback/"
    }
    expiration {
      days = 365
    }
  }
}

resource "aws_iam_role_policy" "apigw_feedback" {
  name = "write-feedback"
  role = aws_iam_role.apigw.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:PutObject"
      Resource = "${aws_s3_bucket.feedback.arn}/feedback/*"
    }]
  })
}

resource "aws_api_gateway_resource" "feedback" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  parent_id   = aws_api_gateway_rest_api.this.root_resource_id
  path_part   = "feedback"
}

# JSON schema (draft-04, the version API Gateway supports): only these fields, all short.
resource "aws_api_gateway_model" "feedback" {
  rest_api_id  = aws_api_gateway_rest_api.this.id
  name         = "Feedback"
  content_type = "application/json"
  schema = jsonencode({
    "$schema"            = "http://json-schema.org/draft-04/schema#"
    type                 = "object"
    additionalProperties = false
    required             = ["page", "kind"]
    properties = {
      page          = { type = "string", enum = ["log", "upgrade"] }
      kind          = { type = "string", enum = ["correct", "wrong_explanation", "wrong_bug", "wrong_advisory", "missed_problem", "other"] }
      item          = { type = "string", maxLength = 120, pattern = "^[A-Za-z0-9_.:()/ +-]*$" }
      model_version = { type = "string", maxLength = 40, pattern = "^[A-Za-z0-9_.-]*$" }
      nxos_version  = { type = "string", maxLength = 20, pattern = "^[A-Za-z0-9().]*$" }
      comment       = { type = "string", maxLength = 500 }
    }
  })
}

resource "aws_api_gateway_request_validator" "body" {
  rest_api_id           = aws_api_gateway_rest_api.this.id
  name                  = "body-only"
  validate_request_body = true
}

resource "aws_api_gateway_method" "feedback_post" {
  rest_api_id          = aws_api_gateway_rest_api.this.id
  resource_id          = aws_api_gateway_resource.feedback.id
  http_method          = "POST"
  authorization        = "NONE"
  api_key_required     = local.internal # same keys and usage plan as /match (public: open, WAF-limited)
  request_validator_id = aws_api_gateway_request_validator.body.id
  request_models       = { "application/json" = aws_api_gateway_model.feedback.name }
}

resource "aws_api_gateway_integration" "feedback_post" {
  rest_api_id             = aws_api_gateway_rest_api.this.id
  resource_id             = aws_api_gateway_resource.feedback.id
  http_method             = aws_api_gateway_method.feedback_post.http_method
  type                    = "AWS"
  integration_http_method = "PUT"
  # one object per request: feedback/<API Gateway request id>
  uri         = "arn:aws:apigateway:${var.region}:s3:path/${aws_s3_bucket.feedback.id}/feedback/{key}"
  credentials = aws_iam_role.apigw.arn
  request_parameters = {
    "integration.request.path.key"            = "context.requestId"
    "integration.request.header.Content-Type" = "'application/json'"
  }
  passthrough_behavior = "NEVER" # any other content type -> 415, so the schema is always applied
  request_templates = {
    "application/json" = <<-EOT
      {"received_ms": $context.requestTimeEpoch, "api_key_id": "$context.identity.apiKeyId", "feedback": $input.json('$')}
    EOT
  }
}

resource "aws_api_gateway_method_response" "feedback_ok" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  resource_id = aws_api_gateway_resource.feedback.id
  http_method = aws_api_gateway_method.feedback_post.http_method
  status_code = "200"
}

resource "aws_api_gateway_method_response" "feedback_error" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  resource_id = aws_api_gateway_resource.feedback.id
  http_method = aws_api_gateway_method.feedback_post.http_method
  status_code = "500"
}

resource "aws_api_gateway_integration_response" "feedback_ok" {
  rest_api_id        = aws_api_gateway_rest_api.this.id
  resource_id        = aws_api_gateway_resource.feedback.id
  http_method        = aws_api_gateway_method.feedback_post.http_method
  status_code        = aws_api_gateway_method_response.feedback_ok.status_code
  response_templates = { "application/json" = "{\"ok\": true}" }
  depends_on         = [aws_api_gateway_integration.feedback_post]
}

resource "aws_api_gateway_integration_response" "feedback_error" {
  rest_api_id        = aws_api_gateway_rest_api.this.id
  resource_id        = aws_api_gateway_resource.feedback.id
  http_method        = aws_api_gateway_method.feedback_post.http_method
  status_code        = aws_api_gateway_method_response.feedback_error.status_code
  selection_pattern  = "[45]\\d{2}" # an S3 error must not look like success to the page
  response_templates = { "application/json" = "{\"ok\": false}" }
  depends_on         = [aws_api_gateway_integration.feedback_post]
}

output "feedback_bucket" {
  value = aws_s3_bucket.feedback.id
}
