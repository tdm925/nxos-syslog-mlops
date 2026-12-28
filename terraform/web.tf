# ---------- Web page for colleagues, served by the same API Gateway ----------
# GET /v1/ returns index.html from a private S3 bucket (API Gateway reads it with its role).
# Page and API share one origin, so the browser needs no CORS, and no CloudFront is required
# (CloudFront was refused: "Your account must be verified before you can add new CloudFront resources").

resource "aws_s3_bucket" "web" {
  bucket        = "${local.name}-web-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "web" {
  bucket                  = aws_s3_bucket.web.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# The pages are the same files for both editions; the public stack marks them with one line in <head>,
# which switches the page to the open variant (no API key field, examples, data notice).
locals {
  edition_tag = local.internal ? "" : "<script>window.ARIADNA_EDITION = 'public'; document.documentElement.classList.add('public');</script>"
  page_index  = replace(file("${path.module}/../web/index.html"), "<!--EDITION-->", local.edition_tag)
  page_check  = replace(file("${path.module}/../web/upgrade.html"), "<!--EDITION-->", local.edition_tag)
}

resource "aws_s3_object" "index" {
  bucket       = aws_s3_bucket.web.id
  key          = "index.html"
  content      = local.page_index
  etag         = md5(local.page_index)
  content_type = "text/html; charset=utf-8"
}

# Second page: GET /v1/upgrade -> upgrade.html (security advisories sorted by the pasted configuration)
resource "aws_s3_object" "upgrade" {
  bucket       = aws_s3_bucket.web.id
  key          = "upgrade.html"
  content      = local.page_check
  etag         = md5(local.page_check)
  content_type = "text/html; charset=utf-8"
}

resource "aws_iam_role_policy" "apigw_web" {
  name = "read-web-page"
  role = aws_iam_role.apigw.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:GetObject"
      Resource = ["${aws_s3_bucket.web.arn}/index.html", "${aws_s3_bucket.web.arn}/upgrade.html"]
    }]
  })
}

# GET / (root of the stage): no API key, the page itself holds no data.
resource "aws_api_gateway_method" "page_get" {
  rest_api_id   = aws_api_gateway_rest_api.this.id
  resource_id   = aws_api_gateway_rest_api.this.root_resource_id
  http_method   = "GET"
  authorization = "NONE"
}

resource "aws_api_gateway_integration" "page_get" {
  rest_api_id             = aws_api_gateway_rest_api.this.id
  resource_id             = aws_api_gateway_rest_api.this.root_resource_id
  http_method             = aws_api_gateway_method.page_get.http_method
  type                    = "AWS"
  integration_http_method = "GET"
  uri                     = "arn:aws:apigateway:${var.region}:s3:path/${aws_s3_bucket.web.id}/${aws_s3_object.index.key}"
  credentials             = aws_iam_role.apigw.arn
}

resource "aws_api_gateway_method_response" "page_get" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  resource_id = aws_api_gateway_rest_api.this.root_resource_id
  http_method = aws_api_gateway_method.page_get.http_method
  status_code = "200"
  response_parameters = {
    "method.response.header.Content-Type" = true
  }
}

resource "aws_api_gateway_integration_response" "page_get" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  resource_id = aws_api_gateway_rest_api.this.root_resource_id
  http_method = aws_api_gateway_method.page_get.http_method
  status_code = aws_api_gateway_method_response.page_get.status_code
  response_parameters = {
    "method.response.header.Content-Type" = "integration.response.header.Content-Type"
  }
  depends_on = [aws_api_gateway_integration.page_get]
}

# GET /upgrade: same pattern as the root page, on its own resource (path part "upgrade").
resource "aws_api_gateway_resource" "upgrade" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  parent_id   = aws_api_gateway_rest_api.this.root_resource_id
  path_part   = "upgrade"
}

resource "aws_api_gateway_method" "upgrade_get" {
  rest_api_id   = aws_api_gateway_rest_api.this.id
  resource_id   = aws_api_gateway_resource.upgrade.id
  http_method   = "GET"
  authorization = "NONE"
}

resource "aws_api_gateway_integration" "upgrade_get" {
  rest_api_id             = aws_api_gateway_rest_api.this.id
  resource_id             = aws_api_gateway_resource.upgrade.id
  http_method             = aws_api_gateway_method.upgrade_get.http_method
  type                    = "AWS"
  integration_http_method = "GET"
  uri                     = "arn:aws:apigateway:${var.region}:s3:path/${aws_s3_bucket.web.id}/${aws_s3_object.upgrade.key}"
  credentials             = aws_iam_role.apigw.arn
}

resource "aws_api_gateway_method_response" "upgrade_get" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  resource_id = aws_api_gateway_resource.upgrade.id
  http_method = aws_api_gateway_method.upgrade_get.http_method
  status_code = "200"
  response_parameters = {
    "method.response.header.Content-Type" = true
  }
}

resource "aws_api_gateway_integration_response" "upgrade_get" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  resource_id = aws_api_gateway_resource.upgrade.id
  http_method = aws_api_gateway_method.upgrade_get.http_method
  status_code = aws_api_gateway_method_response.upgrade_get.status_code
  response_parameters = {
    "method.response.header.Content-Type" = "integration.response.header.Content-Type"
  }
  depends_on = [aws_api_gateway_integration.upgrade_get]
}

# Stage-wide safety net; per-user limits for POST /match stay in the usage plan.
resource "aws_api_gateway_method_settings" "all" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  stage_name  = aws_api_gateway_stage.v1.stage_name
  method_path = "*/*"
  settings {
    throttling_rate_limit  = 10
    throttling_burst_limit = 20
    metrics_enabled        = false
    logging_level          = "OFF"
    data_trace_enabled     = false
  }
}

output "web_url" {
  value = "${aws_api_gateway_stage.v1.invoke_url}/"
}

output "upgrade_url" {
  value = "${aws_api_gateway_stage.v1.invoke_url}/upgrade"
}
