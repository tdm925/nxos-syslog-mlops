resource "aws_budgets_budget" "lab" {
  name         = "${local.name}-monthly"
  budget_type  = "COST"
  limit_amount = var.budget_limit_usd
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 50
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.budget_email]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.budget_email]
  }
}

resource "aws_cloudwatch_metric_alarm" "invocation_errors" {
  alarm_name          = "${local.name}-invocation-errors"
  namespace           = "AWS/SageMaker"
  metric_name         = "Invocation5XXErrors"
  dimensions          = { EndpointName = aws_sagemaker_endpoint.this.name, VariantName = "AllTraffic" }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_description   = "The model container returned a server error"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# ---------- Monitoring: metrics from the model log, alarms by e-mail, one dashboard ----------
# Fits the CloudWatch free tier: 4 custom metrics (of 10), 4 alarm metrics (of 10), 1 dashboard (of 3).
# AWS/SageMaker and AWS/ApiGateway metrics are sent by the services themselves and cost nothing.

locals {
  metrics_ns = local.internal ? "NXOS-Syslog" : "NXOS-Syslog-Public"
  # the SageMaker container writes stdout here; inference.py adds one JSON line of counts per request
  model_log_group = "/aws/sagemaker/Endpoints/${aws_sagemaker_endpoint.this.name}"
  endpoint_dims   = { EndpointName = aws_sagemaker_endpoint.this.name, VariantName = "AllTraffic" }
  api_dims        = { ApiName = aws_api_gateway_rest_api.this.name, Stage = aws_api_gateway_stage.v1.stage_name }
}

# Public stack: create the endpoint log group up front, so the metric filters below have a group to
# attach to before the first request (the internal group was created by SageMaker long ago).
resource "aws_cloudwatch_log_group" "model_public" {
  count             = local.internal ? 0 : 1
  name              = "/aws/sagemaker/Endpoints/${local.name}"
  retention_in_days = 30
}

resource "aws_sns_topic" "alerts" {
  name = "${local.name}-alerts"
}

# AWS sends a confirmation e-mail: alarms reach the inbox only after "Confirm subscription" is clicked.
resource "aws_sns_topic_subscription" "alerts_email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.budget_email
}

# Metric filters: read the counts line, no request text is logged (see log_metrics in inference.py).
resource "aws_cloudwatch_log_metric_filter" "requests" {
  name           = "${local.name}-requests"
  log_group_name = local.model_log_group
  depends_on     = [aws_cloudwatch_log_group.model_public]
  pattern        = "{ $.nxos_metrics = 1 }"
  metric_transformation {
    namespace = local.metrics_ns
    name      = "Requests"
    value     = "1"
    unit      = "Count"
  }
}

resource "aws_cloudwatch_log_metric_filter" "records" {
  name           = "${local.name}-records"
  log_group_name = local.model_log_group
  depends_on     = [aws_cloudwatch_log_group.model_public]
  pattern        = "{ ($.nxos_metrics = 1) && ($.mode = \"log\") }"
  metric_transformation {
    namespace = local.metrics_ns
    name      = "Records"
    value     = "$.unique" # distinct messages, not lines (repeats would inflate the share)
    unit      = "Count"
  }
}

resource "aws_cloudwatch_log_metric_filter" "needs_review" {
  name           = "${local.name}-needs-review"
  log_group_name = local.model_log_group
  depends_on     = [aws_cloudwatch_log_group.model_public]
  pattern        = "{ ($.nxos_metrics = 1) && ($.mode = \"log\") }"
  metric_transformation {
    namespace = local.metrics_ns
    name      = "NeedsReview"
    value     = "$.unique_needs_review"
    unit      = "Count"
  }
}

resource "aws_cloudwatch_log_metric_filter" "upgrade_checks" {
  name           = "${local.name}-upgrade-checks"
  log_group_name = local.model_log_group
  depends_on     = [aws_cloudwatch_log_group.model_public]
  pattern        = "{ ($.nxos_metrics = 1) && ($.mode = \"upgrade\") }"
  metric_transformation {
    namespace = local.metrics_ns
    name      = "UpgradeChecks"
    value     = "1"
    unit      = "Count"
  }
}

resource "aws_cloudwatch_metric_alarm" "api_5xx" {
  alarm_name          = "${local.name}-api-5xx"
  alarm_description   = "More than 2 server errors in an hour on the API (pages or /match)"
  namespace           = "AWS/ApiGateway"
  metric_name         = "5XXError"
  dimensions          = local.api_dims
  statistic           = "Sum"
  period              = 3600
  evaluation_periods  = 1
  threshold           = 2
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# Drift signal: the share of distinct messages matched only by a weak text similarity ("needs review") over a day.
# Counted only when there were at least 20 distinct messages, so one odd paste does not raise it.
resource "aws_cloudwatch_metric_alarm" "needs_review_share" {
  alarm_name          = "${local.name}-needs-review-share"
  alarm_description   = "Over 40% of distinct log messages in a day needed review: new message types or a model problem"
  evaluation_periods  = 1
  threshold           = 40
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]

  metric_query {
    id          = "share"
    expression  = "IF(records >= 20, 100 * review / records, 0)"
    label       = "Needs review, % of distinct messages"
    return_data = true
  }
  metric_query {
    id = "records"
    metric {
      namespace   = local.metrics_ns
      metric_name = "Records"
      period      = 86400
      stat        = "Sum"
    }
  }
  metric_query {
    id = "review"
    metric {
      namespace   = local.metrics_ns
      metric_name = "NeedsReview"
      period      = 86400
      stat        = "Sum"
    }
  }
}

resource "aws_cloudwatch_dashboard" "main" {
  dashboard_name = local.name
  dashboard_body = jsonencode({
    widgets = [
      {
        type = "metric", x = 0, y = 0, width = 12, height = 6
        properties = {
          title = "Requests per hour", region = var.region, stat = "Sum", period = 3600, view = "timeSeries"
          metrics = [
            [local.metrics_ns, "Requests", { label = "all answers" }],
            [local.metrics_ns, "UpgradeChecks", { label = "upgrade page" }],
            ["AWS/ApiGateway", "Count", "ApiName", local.api_dims.ApiName, "Stage", local.api_dims.Stage, { label = "API calls (pages too)" }]
          ]
        }
      },
      {
        type = "metric", x = 12, y = 0, width = 12, height = 6
        properties = {
          title = "Errors per hour", region = var.region, stat = "Sum", period = 3600, view = "timeSeries"
          metrics = [
            ["AWS/ApiGateway", "4XXError", "ApiName", local.api_dims.ApiName, "Stage", local.api_dims.Stage, { label = "API 4xx (key, quota, bad body)" }],
            ["AWS/ApiGateway", "5XXError", "ApiName", local.api_dims.ApiName, "Stage", local.api_dims.Stage, { label = "API 5xx" }],
            ["AWS/SageMaker", "Invocation5XXErrors", "EndpointName", local.endpoint_dims.EndpointName, "VariantName", "AllTraffic", { label = "model 5xx" }]
          ]
        }
      },
      {
        type = "metric", x = 0, y = 6, width = 12, height = 6
        properties = {
          title = "Latency (ms)", region = var.region, period = 3600, view = "timeSeries"
          metrics = [
            ["AWS/ApiGateway", "Latency", "ApiName", local.api_dims.ApiName, "Stage", local.api_dims.Stage, { stat = "p50", label = "API p50" }],
            ["AWS/ApiGateway", "Latency", "ApiName", local.api_dims.ApiName, "Stage", local.api_dims.Stage, { stat = "p90", label = "API p90" }],
            ["AWS/SageMaker", "ModelLatency", "EndpointName", local.endpoint_dims.EndpointName, "VariantName", "AllTraffic", { stat = "p90", id = "ml", visible = false }],
            [{ expression = "ml / 1000", label = "model p90 (ModelLatency is in microseconds)", id = "mlms" }],
            ["AWS/SageMaker", "ModelSetupTime", "EndpointName", local.endpoint_dims.EndpointName, "VariantName", "AllTraffic", { stat = "Maximum", id = "st", visible = false }],
            [{ expression = "st / 1000", label = "cold start, max (serverless setup)", id = "stms" }]
          ]
        }
      },
      {
        type = "metric", x = 12, y = 6, width = 12, height = 6
        properties = {
          title = "Model quality: distinct messages needing review (daily)", region = var.region, period = 86400, view = "timeSeries"
          metrics = [
            [local.metrics_ns, "Records", { stat = "Sum", id = "rec", visible = false }],
            [local.metrics_ns, "NeedsReview", { stat = "Sum", id = "rev", visible = false }],
            [{ expression = "IF(rec > 0, 100 * rev / rec, 0)", label = "needs review, %", id = "share" }]
          ]
          yAxis       = { left = { min = 0, max = 100 } }
          annotations = { horizontal = [{ value = 40, label = "alarm" }] }
        }
      },
      {
        type = "alarm", x = 0, y = 12, width = 24, height = 3
        properties = {
          title  = "Alarms"
          alarms = [
            aws_cloudwatch_metric_alarm.invocation_errors.arn,
            aws_cloudwatch_metric_alarm.api_5xx.arn,
            aws_cloudwatch_metric_alarm.needs_review_share.arn
          ]
        }
      }
    ]
  })
}

output "dashboard_url" {
  value = "https://${var.region}.console.aws.amazon.com/cloudwatch/home?region=${var.region}#dashboards/dashboard/${aws_cloudwatch_dashboard.main.dashboard_name}"
}
