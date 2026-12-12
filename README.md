# nxos-syslog-mlops

Matches Cisco NX-OS syslog lines to the official System Messages Reference
(explanation + recommended action) and serves it from a SageMaker Serverless endpoint.

- Catalog: NX-OS 9.3(10) system messages + 9.3(5) routing messages, supplemented
  with codes from the 10.4(4)M routing reference (e.g. BGP, absent from the 9.3 docs).
- Stage 1: exact lookup by `FACILITY-SEV-MNEMONIC`.
- Stage 2: TF-IDF similarity when the code is unknown or absent; low confidence
  sets `needs_review`.

## Layout

| Path | What |
|---|---|
| `src/parse.py` | raw Cisco page text -> `data/nxos_syslog.json` / `.csv` |
| `src/matcher.py` | the model |
| `src/evaluate.py` | synthetic test set + metrics -> `data/eval_report.json` |
| `scripts/package_model.py` | evaluation gate + `build/model.tar.gz` |
| `inference/inference.py` | SageMaker handlers (`model_fn`, `predict_fn`, ...) |
| `terraform/` | S3, IAM role, model, serverless endpoint, budget, 5XX alarm; `api.tf`: API Gateway with per-user API keys |
| `scripts/invoke.py` | test client |

## Deploy (Windows PowerShell)

Runs as a dedicated IAM user `nxos-deployer` (policy in `iam/nxos-deployer-policy.json`), region eu-north-1.

```powershell
pip install -r requirements.txt
python scripts/package_model.py --version v1      # fails if the evaluation gate fails

cd terraform
copy terraform.tfvars.example terraform.tfvars     # set profile, version, email
terraform init
terraform plan
terraform apply

cd ..
python scripts/invoke.py --profile nxos-deployer "2026 Dec 12 09:41:07 LEAF01 %ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/49 is down (Link failure)" "fan failed in power supply"
```

New model version: re-run `package_model.py --version v2`, set `model_version = "v2"`,
`terraform apply`. The endpoint name stays `nxos-syslog`; only its configuration changes.

## Data

The Cisco-derived files (`data/nxos_syslog.json`, `.csv`, `catalog.json`) are not in git:
they reproduce Cisco documentation text. To rebuild them, save the text of the
Nexus 9000 System Messages Reference pages (9.3(10), routing 9.3(5), 10.4(4)M, routing 10.4(4)M)
from cisco.com into a JSON file `{"raw": {"<source>": "<page text>"}}` and run
`python src/parse.py <file>`.

## Public API

`POST <api_url>` with header `x-api-key`, body `{"lines": ["..."], "k": 1}`.
One key per user (`api_users`), per-key limits: 2 req/s, 500 req/day. Request bodies are not logged.

```powershell
terraform output -json api_keys   # keys are in state: never commit terraform.tfstate
```

## Cost notes

- Serverless inference bills only while requests run; free tier covers 150,000 s/month
  for the first 2 months after the first SageMaker resource is created.
- The budget alerts at 50% of the limit (actual) and 100% (forecast).
- `terraform destroy` removes everything, including the S3 bucket.
- The scikit-learn 1.4-2 image passed its AWS support end date (30 Oct 2026). It still runs,
  but gets no patches. The artifact holds no pickled model (the index is built at startup),
  so moving to another image only means changing `sklearn_image_tag`.

## Known gaps

- Templates with almost no text (e.g. `[chars]`) cannot be told apart without the code.
- Messages missing from Cisco's references are matched to the nearest one with low confidence.

## Lessons learned

- **`ModuleNotFoundError: No module named 'inference'` (endpoint Failed after ~9 min).**
  The scikit-learn container runs `pip install .` on `code/`, but as a non-root user the
  package lands in a user site-packages folder that is not on `sys.path`. Fix:
  `PYTHONPATH=/opt/ml/model/code` in the model environment. Diagnosed with
  `aws logs tail /aws/sagemaker/Endpoints/nxos-syslog`.
- IAM inline policies on a user are limited to 2048 characters; the deployer policy was compacted
  with action wildcards. The console policy summary shows API Gateway as "None" for
  `apigateway:*`, yet `aws apigateway get-rest-apis` works: check with a real call.
- Model and endpoint-config names carry a hash of artifact + image + environment, so a
  change never collides with the old names under `create_before_destroy`.
