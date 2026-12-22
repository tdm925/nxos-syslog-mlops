# Operations

How the service is built, deployed, called and paid for.

[← back to README](../README.md)

## Layout

| Path | What |
|---|---|
| `src/parse.py` | raw Cisco page text -> `data/nxos_syslog.json` / `.csv` |
| `src/matcher.py` | the model |
| `src/summarize.py` | splits a pasted fragment into records (wrapped, glued, CLI prompts, kernel lines), curated rules (mcelog, machine-check decode, status messages), rule-based summary |
| `src/advisories.py` | which security advisories apply to a switch, from its configuration: one rule per advisory, from its "Vulnerable Products" section; configuration findings |
| `terraform/warmup.tf`, `lambda/warmup.py` | keep-warm: EventBridge Scheduler → Lambda → `{"warmup": true}` to the endpoint every 5 minutes, round the clock; the model answers without work or metrics |
| `terraform/public.tf` | public edition only: stage throttling, WAF rate limit per IP |
| `tests/public/*.txt` | synthetic logs used to check that the public build shows no Cisco reference text |
| `terraform/access_logs.tf` | API Gateway access log (who, path, status; no bodies), the account role for it, `POST /check`, saved Logs Insights query |
| `src/docs.py` | Cisco guide references per summary theme: TF-IDF over the pages of 8 NX-OS guides per release train (9.3/10.2/10.6), theme → preferred guides, returns guide, section, page, link and a 1–2 sentence snippet |
| `scripts/build_docs_index.py` | downloads the guides listed in `docs/sources.json` from cisco.com, splits them into pages, writes `data/docs_index.json.gz` (private bucket, not in git) |
| `docs/sources.json` | list of the guides used (titles and cisco.com links only) |
| `src/bugs.py` | related Cisco bugs: exact code + TF-IDF on bug text, NX-OS version status, platform filter |
| `src/evaluate.py` | test set + metrics A–Z -> `data/eval_report.json` |
| `src/evaluate_bugs.py` | bug tests G1–G5 -> `data/eval_bugs.json` |
| `scripts/package_model.py` | evaluation gate + `build/model.tar.gz` |
| `inference/inference.py` | SageMaker handlers (`model_fn`, `predict_fn`, ...) |
| `terraform/` | S3, IAM role, model, serverless endpoint, budget, 5XX alarm; `api.tf`: API Gateway with per-user API keys |
| `scripts/invoke.py` | test client |
| `terraform/monitoring.tf` | budget; CloudWatch: 4 metrics from a counts line in the model log (requests, distinct messages, distinct messages needing review, upgrade checks; no request text), 3 alarms by e-mail (model 5xx, API 5xx, share of distinct messages needing review over 40% a day), dashboard `nxos-syslog`; within the free tier |
| `iam/github-ci-monitoring-policy.json` | extra inline policy of the CI role for the monitoring resources (metric filters, dashboard, alarms, SNS topic) |
| `terraform/feedback.tf` | `POST /v1/feedback` (API key in the internal edition): API Gateway checks the body against a JSON schema (short fields only) and writes it to a private S3 bucket, no Lambda; kept 365 days |
| `scripts/feedback_report.py` | summary of the feedback: share of "correct" per page and model version, most reported items |
| `scripts/draft_advisory_rules.py` | after each deploy: advisories without an applicability rule → one GitHub issue each, with the CLI check from the advisory and a draft rule |
| `web/index.html` + `terraform/web.tf` | page for colleagues: `GET /v1/` of the same API, read from a private S3 bucket |
| `web/upgrade.html` | second page, `GET /v1/upgrade`: "Security & config checks" (renamed from "Upgrade & security", then "Security advisories & config checks"; same API, `"mode": "upgrade"`); several configs (pasted one after another or as files) are split in the browser, sent one request per device and shown as a fleet table, an advisory-by-device summary and a CSV |

## CI/CD (GitHub Actions)

`.github/workflows/deploy.yml`, on push to `main` (code paths only) or manual run:

1. AWS credentials via OIDC: role `github-ci-nxos-syslog`, trusted only for `repo:tdm925@37924477/nxos-syslog-mlops@1494828857:ref:refs/heads/main`
   (`iam/github-ci-trust-policy.json`). No access keys stored in GitHub.
2. Dataset, bug list and security advisories from the versioned bucket `nxos-syslog-data-*` (not in git).
   Security advisories come from the Cisco PSIRT openVuln API. The Cisco API credentials are not stored in the repo
   or in CI: `python scripts/fetch_psirt.py` runs locally (credentials from environment variables or a prompt) and
   writes `data/psirt.json`, which is uploaded to `s3://…/psirt/psirt.json`. Without that file the build still works
   and the page shows no advisories.
   Cisco guide index: `python scripts/build_docs_index.py` runs locally and the result is uploaded to
   `s3://…/docs/docs_index.json.gz`. The guide text stays in the private bucket and inside the model archive;
   the repo has only the list of guides and links. Without the file the page shows no guide references.
   CI refreshes the advisories every Monday (schedule in `deploy.yml`) with the credentials stored as GitHub Actions
   secrets `CISCO_CLIENT_ID` / `CISCO_CLIENT_SECRET`. An unchanged file keeps the model archive byte-identical, so
   the endpoint is only redeployed when Cisco published something new.
3. Evaluation gate + build. Version = `c-<hash of dataset + model code>`; the archive is byte-identical
   for identical inputs, so a push that does not change the model does not redeploy the endpoint.
4. `terraform plan` + `apply` against the S3 remote state (`terraform/backend.tf`, native S3 locking).
5. Smoke test: the deployed endpoint must answer with the new version.
6. If the advisory refresh fails (for example an expired Cisco API secret), CI opens one issue labelled `psirt-refresh`
   with the last log lines (credentials removed) and adds a comment on later failures; the page keeps the last good data.
7. Advisories without an applicability rule: one GitHub issue each with a draft rule (`scripts/draft_advisory_rules.py`,
   `issues: write` permission). Never blocks the deploy.

Repository settings: variable `AWS_ROLE_ARN`, secret `BUDGET_EMAIL`.
The CI role name deliberately does not match `nxos-syslog-*`: the deploy policy may edit those roles,
and a role that can edit its own policy can grant itself anything.

## Deploy manually (Windows PowerShell)

Runs as a dedicated IAM user `nxos-deployer` (policy in `iam/nxos-deployer-policy.json`), region eu-north-1.

```powershell
pip install -r requirements.txt
python scripts/package_model.py                   # gate + build, prints the content-hash version

cd terraform
copy terraform.tfvars.example terraform.tfvars     # set profile and email; model_version = printed version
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
Nexus 9000 System Messages Reference pages from cisco.com into a JSON file
`{"raw": {"<source>": "<page text>"}}` and run `python src/parse.py <file>`.
The runtime catalog (6180 codes) uses the 9.3(10) and routing 9.3(5) texts first; codes missing there are
filled from routing 10.4(4)M, then 10.2(7)M (+ routing), 10.4(4)M, 10.6(2)F (+ routing), in that order.

The bug list (`data/nxos-bugs-kb.json`) is collected from the Open / Resolved / Known issues tables of
the public Nexus 9000 NX-OS release notes, plus a few bugs checked by hand in Cisco Bug Search Tool
(status, severity, fixed releases). It is kept only in the private bucket; the public edition gets the release-notes part only (see [Public edition](#public-edition)).

## Public API

`POST <api_url>` with header `x-api-key` (internal edition; the public edition takes no key and is rate-limited), body `{"text": "<pasted log fragment>", "k": 3}`
(wrapped lines are re-joined, response has `summary`) or `{"lines": ["..."]}` (one match per line).
Optional `"version": "9.3(16)"` and `"model": "N9K-C93180YC-FX"` add related bugs; without them the
version is taken from `NXOS: version ...` and the model from an `N9K-...` string in the text.
Up to 200 log records are matched per request; routine kernel lines do not count.
`{"mode": "upgrade", "version": "9.3(9)", "target": "9.3(16)", "text": "<show running-config or show feature>"}`
returns `upgrade` (`new_in_target`: advisories listed for the target but not for the current version): each advisory for the version with `status` (`applies`, `upgrade_only`, `check`,
`not_applicable`), the reason, a mitigation where one exists and whether the target release fixes it.
Only `feature` lines and a few global commands are read; the configuration is not stored or logged.
One key per user (`api_users`), per-key limits: 2 req/s, 500 req/day. Request bodies are not logged.
The Security & config checks page posts to `POST /check`: the same endpoint and body as `/match`, a path of its
own only so that usage can be counted per page.

```powershell
terraform output -json api_keys   # keys are in state: never commit terraform.tfstate
```

### Usage per user

The stage writes an access log (`/aws/apigateway/nxos-syslog-access`, kept 90 days): request id, time,
API key id, method, path (`/match` = log explanations, `/check` = config checks, one request per device;
`/feedback`), status, latency, response size. No bodies, no client IP.
CloudWatch → Logs Insights → Saved queries → `nxos-syslog/usage-by-user` gives requests per key id and path;
`terraform output api_key_ids` maps key ids to user names. Requests per key per day without the path:
API Gateway → Usage plans → `nxos-syslog-colleagues` → API keys → Usage.

## Public edition

The same code also runs as an open site (stack `nxos-syslog-public`, approved by the company). It differs in
what it shows and how it is protected:

| | internal (`nxos-syslog`) | public (`nxos-syslog-public`) |
|---|---|---|
| Access | personal API key, usage plan per key | no key; stage throttling 5 req/s for all; AWS WAF: 100 requests per IP in 5 minutes |
| Message texts | explanation and action from the Cisco System Messages Reference | code, severity, message format and a link to the reference; curated texts and all themes as usual |
| Guide references | section, page, link, 1–2 sentence snippet | section, page, link (no snippet) |
| Bugs | release notes + manual checks in Bug Search | release notes only (`bst`, symptoms, workaround removed at build time) |
| Advisories, config checks | yes | yes |

How it is built and deployed:
- `python scripts/package_model.py --edition public` builds `build-public/model.tar.gz` (version `p-…`) and then
  runs the packaged model on `tests/public/*.txt`; the build fails if any answer carries a catalog explanation or
  action, a guide snippet or a Bug Search field.
- Terraform: `-var edition=public` and its own state (`-backend-config="key=nxos-syslog-public/terraform.tfstate"`).
  The pages are the same files; the public stack adds one line to `<head>` that hides the key field and shows the
  data notice and the "Load an example" button (`terraform/web.tf`). WAF and throttling: `terraform/public.tf`.
- CI runs both: internal first, then the public build, plan, apply and a smoke test without a key that also checks
  that the answer has no explanation text and a cisco.com reference link.
- CI role policies: deploy, monitoring (`iam/github-ci-monitoring-policy.json`), advisories bucket,
  WAF (`iam/github-ci-public-policy.json`) and keep-warm Lambda/Scheduler (`iam/github-ci-warmup-policy.json`).

## Cost notes

- Serverless inference bills only while requests run; free tier covers 150,000 s/month
  for the first 2 months after the first SageMaker resource is created.
- The budget alerts at 50% of the limit (actual) and 100% (forecast).
- `terraform destroy` removes everything, including the S3 bucket.
- Keep-warm pings (both stacks, every 5 minutes): about 8,600 per stack per month; Lambda and Scheduler stay in
  the free tier, SageMaker bills milliseconds per ping. It removes the 15-25 s cold start for the first request
  after a pause (AWS does not document the idle time after which a serverless endpoint unloads).
- Public edition: AWS WAF is about $5/month for the web ACL + $1 per rule + $0.60 per million requests,
  plus serverless time per request. Its budget alarm is separate (`nxos-syslog-public-monthly`).
- The scikit-learn 1.4-2 image passed its AWS support end date (30 Oct 2026). It still runs,
  but gets no patches. The artifact holds no pickled model (the index is built at startup),
  so moving to another image only means changing `sklearn_image_tag`.

