# Remote state: shared by your PC and GitHub Actions.
# The state holds the API keys, so the bucket is private, versioned and encrypted.
# The bucket itself is created once with the AWS CLI (see README, "CI/CD"), not by this code:
# Terraform cannot store its state in a bucket it has not created yet.
terraform {
  backend "s3" {
    bucket       = "nxos-syslog-tfstate-220147487199"
    key          = "nxos-syslog/terraform.tfstate"
    region       = "eu-north-1"
    encrypt      = true
    use_lockfile = true # S3-native locking, no DynamoDB table
  }
}
