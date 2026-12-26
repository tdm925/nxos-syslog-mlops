# ---------- Public edition only: short address (custom domain) ----------
# The DNS zone of morethan.cloud stays at OVH, so the two DNS records are added there by hand.
# Two phases, so that CI never waits for a human:
#   1. public_domain set, public_domain_ready = false: request a free ACM certificate (DNS validation).
#      CI prints the validation CNAME; add it at OVH. ACM shows "Issued" a few minutes later.
#   2. public_domain_ready = true: create the API Gateway custom domain, map it to stage v1, and
#      print its target. Add a CNAME  <public_domain> -> <target>  at OVH.
# A regional API needs the certificate in the same region (eu-north-1). The WAF stays on the stage,
# so requests through the short address get the same limits.

locals {
  domain_on    = !local.internal && var.public_domain != ""
  domain_ready = local.domain_on && var.public_domain_ready
}

resource "aws_acm_certificate" "public" {
  count             = local.domain_on ? 1 : 0
  domain_name       = var.public_domain
  validation_method = "DNS"
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_acm_certificate_validation" "public" {
  count           = local.domain_ready ? 1 : 0
  certificate_arn = aws_acm_certificate.public[0].arn
  timeouts {
    create = "10m"
  }
}

resource "aws_api_gateway_domain_name" "public" {
  count                    = local.domain_ready ? 1 : 0
  domain_name              = var.public_domain
  regional_certificate_arn = aws_acm_certificate_validation.public[0].certificate_arn
  security_policy          = "TLS_1_2"
  endpoint_configuration {
    types = ["REGIONAL"]
  }
}

# Root of the short address = stage v1, so https://<public_domain>/ is the log page
# and https://<public_domain>/upgrade the config page.
resource "aws_api_gateway_base_path_mapping" "public" {
  count       = local.domain_ready ? 1 : 0
  api_id      = aws_api_gateway_rest_api.this.id
  stage_name  = aws_api_gateway_stage.v1.stage_name
  domain_name = aws_api_gateway_domain_name.public[0].domain_name
}

output "dns_records_to_add_at_ovh" {
  value = !local.domain_on ? "" : join("\n", concat(
    [for o in aws_acm_certificate.public[0].domain_validation_options :
    "1) certificate validation: CNAME  ${trimsuffix(o.resource_record_name, ".")}  ->  ${o.resource_record_value}"],
    local.domain_ready ?
    ["2) short address:          CNAME  ${var.public_domain}  ->  ${aws_api_gateway_domain_name.public[0].regional_domain_name}"] :
    ["2) short address: after step 1 shows Issued in ACM, set public_domain_ready = true and push"]
  ))
}
