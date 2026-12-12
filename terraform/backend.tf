terraform {
  backend "s3" {
    bucket       = "nxos-syslog-tfstate-220147487199"
    key          = "nxos-syslog/terraform.tfstate"
    region       = "eu-north-1"
    encrypt      = true
    use_lockfile = true
  }
}
