data "aws_caller_identity" "current" {}

locals {
  internal    = var.edition == "internal"
  name        = local.internal ? "nxos-syslog" : "nxos-syslog-public"
  model_key   = "models/${var.model_version}/model.tar.gz"
  artifact    = "${path.module}/../${local.internal ? "build" : "build-public"}/model.tar.gz"
  name_suffix = replace(var.model_version, "/[^a-zA-Z0-9-]/", "-")

  container_env = {
    SAGEMAKER_PROGRAM          = "inference.py"
    SAGEMAKER_SUBMIT_DIRECTORY = "/opt/ml/model/code"
    SAGEMAKER_REGION           = var.region
    # The container pip-installs the code as a user package that is not on sys.path
    # (ModuleNotFoundError: inference); import it straight from the code folder instead.
    PYTHONPATH     = "/opt/ml/model/code"
    LOW_CONFIDENCE = "0.30"
    # One gunicorn worker: each worker loads the model on its own first request (8-12 s), and with two workers
    # the keep-warm ping warmed only one of them, so a user could still land on the cold one. Requests are
    # short (~1 s); a second concurrent request gets a second container (max concurrency 2).
    SAGEMAKER_MODEL_SERVER_WORKERS = "1"
  }

  # Any change to the artifact, image or environment gives new model/config names,
  # so create_before_destroy never collides with the old ones.
  deploy_hash = substr(md5("${filemd5(local.artifact)}${jsonencode(local.container_env)}${var.sklearn_image_tag}"), 0, 8)
  deploy_name = "${local.name}-${local.name_suffix}-${local.deploy_hash}"
}

# ---------- artifact storage ----------
resource "aws_s3_bucket" "artifacts" {
  bucket        = "${local.name}-artifacts-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_object" "model" {
  bucket = aws_s3_bucket.artifacts.id
  key    = local.model_key
  source = local.artifact
  etag   = filemd5(local.artifact)
}

# ---------- execution role ----------
data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["sagemaker.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "sagemaker" {
  name               = "${local.name}-sagemaker-exec"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

data "aws_iam_policy_document" "exec" {
  statement {
    sid       = "ReadModelArtifacts"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.artifacts.arn}/models/*"]
  }
  statement {
    sid       = "PullPrebuiltImage"
    actions   = ["ecr:GetAuthorizationToken", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"]
    resources = ["*"]
  }
  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
    resources = ["arn:aws:logs:${var.region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/sagemaker/*"]
  }
  statement {
    sid       = "Metrics"
    actions   = ["cloudwatch:PutMetricData"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "exec" {
  role   = aws_iam_role.sagemaker.id
  policy = data.aws_iam_policy_document.exec.json
}

# ---------- model + serverless endpoint ----------
data "aws_sagemaker_prebuilt_ecr_image" "sklearn" {
  repository_name = "sagemaker-scikit-learn"
  image_tag       = var.sklearn_image_tag
}

resource "aws_sagemaker_model" "this" {
  name               = local.deploy_name
  execution_role_arn = aws_iam_role.sagemaker.arn

  primary_container {
    image          = data.aws_sagemaker_prebuilt_ecr_image.sklearn.registry_path
    model_data_url = "s3://${aws_s3_bucket.artifacts.id}/${aws_s3_object.model.key}"
    environment    = local.container_env
  }

  depends_on = [aws_iam_role_policy.exec]

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_sagemaker_endpoint_configuration" "this" {
  name = local.deploy_name

  production_variants {
    variant_name = "AllTraffic"
    model_name   = aws_sagemaker_model.this.name

    serverless_config {
      memory_size_in_mb = var.serverless_memory_mb
      max_concurrency   = var.serverless_max_concurrency
    }
  }

  lifecycle {
    create_before_destroy = true
  }
}

# Endpoint name is stable; a new model version swaps the configuration underneath it.
resource "aws_sagemaker_endpoint" "this" {
  name                 = local.name
  endpoint_config_name = aws_sagemaker_endpoint_configuration.this.name
}
