# ---------- Public edition only: limits instead of API keys ----------
# No API key, so no per-user usage plan. Instead:
#   - stage throttling: at most 5 requests/s (burst 10) for everybody together, so the serverless
#     endpoint (max concurrency 2) is never flooded;
#   - AWS WAF on the stage: one IP may send at most var.public_rate_per_ip requests in 5 minutes.
# No AWS managed rule groups: their body-size rule blocks bodies over 8 KB, and pasted logs are larger.

resource "aws_api_gateway_method_settings" "public" {
  count       = local.internal ? 0 : 1
  rest_api_id = aws_api_gateway_rest_api.this.id
  stage_name  = aws_api_gateway_stage.v1.stage_name
  method_path = "*/*"
  settings {
    throttling_rate_limit  = 5
    throttling_burst_limit = 10
    metrics_enabled        = false
    logging_level          = "OFF" # no execution log: it could contain request bodies
  }
}

resource "aws_wafv2_web_acl" "public" {
  count = local.internal ? 0 : 1
  name  = "${local.name}-acl"
  scope = "REGIONAL"

  default_action {
    allow {}
  }

  rule {
    name     = "rate-per-ip"
    priority = 1
    action {
      block {}
    }
    statement {
      rate_based_statement {
        limit                 = var.public_rate_per_ip
        aggregate_key_type    = "IP"
        evaluation_window_sec = 300
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name}-rate-per-ip"
      sampled_requests_enabled   = false # sampled requests would keep request details
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${local.name}-acl"
    sampled_requests_enabled   = false
  }
}

resource "aws_wafv2_web_acl_association" "public" {
  count        = local.internal ? 0 : 1
  resource_arn = aws_api_gateway_stage.v1.arn
  web_acl_arn  = aws_wafv2_web_acl.public[0].arn
}
