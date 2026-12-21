# ---------- Keep the serverless endpoint warm ----------
# SageMaker Serverless unloads the model after some idle minutes, and the next request then waits 15-25 s
# (cold start). EventBridge Scheduler calls a small Lambda every 5 minutes, round the clock; the Lambda sends
# {"warmup": true} straight to the endpoint (not through API Gateway, so the access log and API metrics stay clean).
# The model answers it without work and without a metrics line. Cost: Lambda and Scheduler stay in the free tier;
# SageMaker bills a few milliseconds per ping (cents per month).

variable "warmup_rate" {
  description = "How often to ping the endpoint (EventBridge Scheduler rate expression)"
  type        = string
  default     = "rate(5 minutes)"
}

data "archive_file" "warmup" {
  type        = "zip"
  source_file = "${path.module}/../lambda/warmup.py"
  output_path = "${path.module}/.build/warmup-${var.edition}.zip"
}

resource "aws_iam_role" "warmup_lambda" {
  name = "${local.name}-warmup-lambda"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "warmup_lambda" {
  role = aws_iam_role.warmup_lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "sagemaker:InvokeEndpoint", Resource = aws_sagemaker_endpoint.this.arn },
      { Effect   = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"],
        Resource = "${aws_cloudwatch_log_group.warmup.arn}:*" }
    ]
  })
}

resource "aws_cloudwatch_log_group" "warmup" {
  name              = "/aws/lambda/${local.name}-warmup"
  retention_in_days = 7
}

resource "aws_lambda_function" "warmup" {
  function_name    = "${local.name}-warmup"
  role             = aws_iam_role.warmup_lambda.arn
  runtime          = "python3.12"
  handler          = "warmup.handler"
  filename         = data.archive_file.warmup.output_path
  source_code_hash = data.archive_file.warmup.output_base64sha256
  timeout          = 60 # a cold endpoint answers in up to ~25 s
  memory_size      = 128
  environment {
    variables = { ENDPOINT_NAME = aws_sagemaker_endpoint.this.name }
  }
  depends_on = [aws_cloudwatch_log_group.warmup]
}

resource "aws_iam_role" "warmup_scheduler" {
  name = "${local.name}-warmup-scheduler"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "scheduler.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "warmup_scheduler" {
  role = aws_iam_role.warmup_scheduler.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.warmup.arn }]
  })
}

resource "aws_scheduler_schedule" "warmup" {
  name                = "${local.name}-warmup"
  schedule_expression = var.warmup_rate
  flexible_time_window {
    mode = "OFF"
  }
  target {
    arn      = aws_lambda_function.warmup.arn
    role_arn = aws_iam_role.warmup_scheduler.arn
    retry_policy {
      maximum_retry_attempts = 0 # the next ping comes in 5 minutes anyway
    }
  }
}
