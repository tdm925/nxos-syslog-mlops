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

  # Visitor countries, without storing any IP address. A geo match statement adds the label
  # awswaf:clientip:geo:country:<ISO code> to every request it inspects, whether it matches or not,
  # and WAF publishes a CloudWatch count per label. The rule only counts (never blocks), and its
  # country list (AQ, Antarctica) is a placeholder: the labels are what we want.
  rule {
    name     = "country-label"
    priority = 0
    action {
      count {}
    }
    statement {
      geo_match_statement {
        country_codes = ["AQ"]
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name}-country-label"
      sampled_requests_enabled   = false
    }
  }

  # Visitors from Russia: networks there stall long transfers to the short address's AWS IPs
  # (about 16 KB, then nothing), while the direct execute-api address works. So a request for the
  # short address from RU gets a tiny 302 to the direct address instead. Other countries and the
  # direct address itself are not touched (the Host header check prevents a loop).
  dynamic "rule" {
    for_each = local.domain_on ? {
      "ru-redirect-upgrade" = { priority = 1, page = "upgrade", path = "/upgrade" }
      "ru-redirect-root"    = { priority = 2, page = "", path = "" }
    } : {}
    content {
      name     = rule.key
      priority = rule.value.priority
      action {
        block {
          custom_response {
            response_code = 302
            response_header {
              name  = "Location"
              value = "${aws_api_gateway_stage.v1.invoke_url}/${rule.value.page}"
            }
          }
        }
      }
      statement {
        and_statement {
          statement {
            label_match_statement {
              scope = "LABEL"
              key   = "awswaf:clientip:geo:country:RU"
            }
          }
          statement {
            byte_match_statement {
              search_string         = var.public_domain
              positional_constraint = "EXACTLY"
              field_to_match {
                single_header {
                  name = "host"
                }
              }
              text_transformation {
                priority = 0
                type     = "LOWERCASE"
              }
            }
          }
          statement {
            byte_match_statement {
              search_string         = rule.value.path == "" ? "/" : rule.value.path
              positional_constraint = "STARTS_WITH"
              field_to_match {
                uri_path {}
              }
              text_transformation {
                priority = 0
                type     = "NONE"
              }
            }
          }
        }
      }
      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = "${local.name}-${rule.key}"
        sampled_requests_enabled   = false
      }
    }
  }

  rule {
    name     = "rate-per-ip"
    priority = 10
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

# Requests per country (page loads and analyses together; not unique visitors).
resource "aws_cloudwatch_dashboard" "countries" {
  count          = local.internal ? 0 : 1
  dashboard_name = "${local.name}-countries"
  dashboard_body = jsonencode({
    widgets = [{
      type   = "metric"
      x      = 0
      y      = 0
      width  = 24
      height = 9
      properties = {
        title                = "Public demo: requests per country (totals for the selected time range)"
        region               = var.region
        view                 = "bar"
        setPeriodToTimeRange = true
        stat                 = "Sum"
        metrics = [[{
          id         = "c"
          expression = "SEARCH('WebACL=\"${aws_wafv2_web_acl.public[0].name}\" LabelNamespace=\"awswaf:clientip:geo:country\" MetricName=\"AllowedRequests\"', 'Sum', 86400)"
          label      = ""
        }]]
      }
    }]
  })
}
