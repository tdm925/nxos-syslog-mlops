output "endpoint_name" {
  value = aws_sagemaker_endpoint.this.name
}

output "model_s3_uri" {
  value = "s3://${aws_s3_bucket.artifacts.id}/${aws_s3_object.model.key}"
}

output "image" {
  value = data.aws_sagemaker_prebuilt_ecr_image.sklearn.registry_path
}
