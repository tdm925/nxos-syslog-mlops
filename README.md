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
| `src/summarize.py` | re-joins wrapped lines, curated rules for generic daemon messages, rule-based summary |
| `src/evaluate.py` | synthetic test set + metrics -> `data/eval_report.json` |
| `scripts/package_model.py` | evaluation gate + `build/model.tar.gz` |
| `inference/inference.py` | SageMaker handlers (`model_fn`, `predict_fn`, ...) |
| `terraform/` | S3, IAM role, model, serverless endpoint, budget, 5XX alarm; `api.tf`: API Gateway with per-user API keys |
| `scripts/invoke.py` | test client |
| `web/index.html` + `terraform/web.tf` | page for colleagues: `GET /v1/` of the same API, read from a private S3 bucket |

## CI/CD (GitHub Actions)

`.github/workflows/deploy.yml`, on push to `main` (code paths only) or manual run:

1. AWS credentials via OIDC: role `github-ci-nxos-syslog`, trusted only for `repo:tdm925@37924477/nxos-syslog-mlops@1494828857:ref:refs/heads/main`
   (`iam/github-ci-trust-policy.json`). No access keys stored in GitHub.
2. Dataset from the versioned bucket `nxos-syslog-data-*` (not in git).
3. Evaluation gate + build. Version = `c-<hash of dataset + model code>`; the archive is byte-identical
   for identical inputs, so a push that does not change the model does not redeploy the endpoint.
4. `terraform plan` + `apply` against the S3 remote state (`terraform/backend.tf`, native S3 locking).
5. Smoke test: the deployed endpoint must answer with the new version.

Repository settings: variable `AWS_ROLE_ARN`, secret `BUDGET_EMAIL`.
The CI role name deliberately does not match `nxos-syslog-*`: the deploy policy may edit those roles,
and a role that can edit its own policy can grant itself anything.

## Deploy manually (Windows PowerShell)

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

Since CI/CD, deploy through a push to `main`. A manual `terraform apply` must use the same
`model_version` as the last CI build, otherwise it rolls the endpoint back.

## Data

The Cisco-derived files (`data/nxos_syslog.json`, `.csv`, `catalog.json`) are not in git:
they reproduce Cisco documentation text. To rebuild them, save the text of the
Nexus 9000 System Messages Reference pages (9.3(10), routing 9.3(5), 10.4(4)M, routing 10.4(4)M)
from cisco.com into a JSON file `{"raw": {"<source>": "<page text>"}}` and run
`python src/parse.py <file>`.

## Public API

`POST <api_url>` with header `x-api-key`, body `{"text": "<pasted log fragment>", "k": 3}`
(v2: wrapped lines are re-joined, response has `summary`) or `{"lines": ["..."]}` (one match per line).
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

## Versions

| Version | Change | Gate |
|---|---|---|
| v1 | exact code lookup + TF-IDF similarity | A >= 0.99, B top-1 >= 0.80 |
| v2 | pasted fragments: wrapped lines re-joined, curated rules for `DAEMON-*-SYSTEM_MSG` (mcelog), rule-based summary (groups, themes, actions, Cisco action/explanation conflicts) | + E: 300 synthetic records wrapped at 140 chars must re-join exactly |
| c-a22e9939cb | CLI prompt lines (`host# show logging ...`) and text before the first record are skipped; found on a real 48-record fragment where the prompt became a "needs review" record | + F: a CLI session with prompts must yield exactly the log records |

## Known gaps

- Templates with almost no text (e.g. `[chars]`) cannot be told apart without the code.
- Messages missing from Cisco's references are matched to the nearest one with low confidence.
- A wrapped continuation that happens to start with a date or `%CODE` is taken as a new record.
- The summary is rule-based: it groups and labels, it does not reason about causes (an LLM step could).

## Lessons learned

- First CI run: `Could not assume role with OIDC: Not authorized to perform sts:AssumeRoleWithWebIdentity`.
  Repositories created after July 15, 2026 get an immutable `sub` claim with numeric owner and repo IDs
  (`repo:tdm925@37924477/nxos-syslog-mlops@1494828857:...`), not `repo:tdm925/nxos-syslog-mlops:...`.
  IDs from `GET https://api.github.com/repos/tdm925/nxos-syslog-mlops` (`owner.id`, `id`).

- The evaluation gate caught a real bug in v2 before deployment: re-joining wrapped lines lost the
  space when the wrap fell right after one (`E_wrapped_lines_rejoined: false`, build refused).

- **`ModuleNotFoundError: No module named 'inference'` (endpoint Failed after ~9 min).**
  The scikit-learn container runs `pip install .` on `code/`, but as a non-root user the
  package lands in a user site-packages folder that is not on `sys.path`. Fix:
  `PYTHONPATH=/opt/ml/model/code` in the model environment. Diagnosed with
  `aws logs tail /aws/sagemaker/Endpoints/nxos-syslog`.
- IAM inline policies on a user are limited to 2048 characters; the deployer policy was compacted
  with action wildcards. The console policy summary shows API Gateway as "None" for
  `apigateway:*`, yet `aws apigateway get-rest-apis` works: check with a real call.
- CloudFront refused with "Your account must be verified before you can add new CloudFront
  resources". Workaround: API Gateway serves the page itself (`GET /` -> S3 `GetObject` with the
  API role). Page and API share one origin, so CORS is not needed at all.
- Model and endpoint-config names carry a hash of artifact + image + environment, so a
  change never collides with the old names under `create_before_destroy`.
