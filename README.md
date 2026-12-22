# Ariadna — nxos-syslog-mlops

**Paste a Cisco Nexus log fragment, get what it means and what to do.**

**Try the public demo:** [Log explainer](https://nnx4bhf35i.execute-api.eu-north-1.amazonaws.com/v1/) · [Security & config checks](https://nnx4bhf35i.execute-api.eu-north-1.amazonaws.com/v1/upgrade). No sign-up and no key. Press "Load an example", or paste your own log or `show running-config`. Nothing you paste is stored or logged.

> **Why "Ariadna".** In the Greek myth, Ariadne gave Theseus a thread to find his way out of the
> Labyrinth. This tool does the same for a network engineer: it is a thread through thousands of log
> lines to the cause, and through dozens of security advisories to the ones that really apply.
> *Ariadna* is the spelling used in Russian, Spanish and Polish; the team that uses the tool speaks
> Russian. The name is not tied to NX-OS, so it can stay if other platforms (IOS-XE) are added later.

A small production ML service for a network support team: it matches NX-OS syslog lines to the
Cisco System Messages Reference, decodes Linux kernel machine-check errors from OBFL stack traces
and console output, links messages to known Cisco bugs for the device's NX-OS version and summarises
the whole fragment. Built to practise the MLOps engineer role end to end on AWS: data, evaluation
gate, serverless inference, IaC, CI/CD.

![Summary of a log fragment](docs/summary.png)

*100 records from a real switch log over three weeks (host renamed): routing adjacency drops,
interface flaps and flow control on one timeline. 16 records are flagged "needs review": the model
says when it is not sure instead of guessing.*

## Why

Support engineers paste logs from customer switches every day. Cisco documents each syslog message
(explanation + recommended action), but in thousands of pages per release. Real logs are messier:
wrapped lines, CLI prompts, records glued together in a forwarded e-mail, generic `DAEMON-*-SYSTEM_MSG`
wrappers, and Linux kernel output (`<7>[58873454.159] EDAC ...`) from `show logging onboard` that no
Cisco reference covers. This tool answers in seconds. It runs in two editions: an internal one for the support team (personal API keys)
and a public demo (see [Public edition](#public-edition)).

## Architecture

```mermaid
flowchart LR
  U[Engineer's browser] -->|GET /v1/, /v1/upgrade| AG[API Gateway REST<br/>internal: API keys + usage plan<br/>public: WAF + throttling]
  U -->|POST /v1/match, /v1/check| AG
  AG -->|GetObject| WEB[(S3: pages)]
  AG -->|POST /v1/feedback| FB[(S3: feedback)]
  AG -->|InvokeEndpoint| SM[SageMaker Serverless<br/>scikit-learn container]
  SM -->|model.tar.gz| ART[(S3: model artifacts)]
  SCH[EventBridge Scheduler<br/>every 5 min] --> WL[Lambda warmup] -->|warmup ping| SM
  GH[GitHub Actions] -->|OIDC, no keys| ROLE[IAM role github-ci]
  ROLE --> DATA[(S3: dataset, versioned)]
  ROLE -->|terraform apply| TF[(S3: Terraform state<br/>native locking)]
  ROLE --> AG & SM & ART
```

Push to `main` → fetch dataset → evaluation gate → build (content-hash version) → `terraform apply`
→ smoke test against the live endpoint. The same pipeline then builds and deploys the public edition
(its own Terraform state, same diagram). No access key exists anywhere: CI uses OIDC, people use
a dedicated deployer user.

## Results

Evaluation gate (`src/evaluate.py`), run on every build; a failing gate stops the deploy:

| Test | What | Result |
|---|---|---|
| A | line with a known code → exact entry | 100% |
| B | line without code → right template (6180 entries) | top-1 85.9%, top-3 89.8% (94.4% when the template has 4+ words) |
| C | code renamed between releases → found by text | 94.7% |
| D | confidence: known vs. held-out messages (500 entries removed from the index) | median 0.47 vs 0.33; `needs_review` below 0.30 |
| E | 300 records wrapped at 140 chars → re-joined exactly | pass |
| F | CLI session with prompts → only log records kept | pass |
| H | real mcelog wordings → curated rules; severity from the code, not from a hostname like `SW-6-314` | pass |
| I | kernel EDAC lines from an OBFL stack trace → one record per machine-check event, status decoded | pass |
| J | records glued without line breaks (forwarded e-mail) → split | pass |
| K | boot console: `*_OK` messages not counted as problems, inner `<<%CODE>>` used, `mce: [Hardware Error]` decoded | pass |
| L | kernel boot output → grouped by kernel level, not matched to the catalog; `panic=5` / `mtdoops` are not problems | pass |
| M | 1300-line real log: repeats matched once (no 200-record cut), daemon text without a code not forced onto a catalog entry, transceiver flapping on two ports found as a pattern, an unknown code keeps its own severity | pass |
| N | full `show logging onboard`: kernel panic reason (WATCHDOG HIT) and watchdog gap read from the stack trace; OBFL sections after it (exception log, card uptime records, boot history) are not glued to the last kernel record and give reset reasons, exceptions and boot count | pass |
| O | free-text `%USER/DAEMON/CRON-n-SYSTEM_MSG: … - process` lines are labelled by process, not forced onto a catalog code; an unknown code whose closest text is from another facility is shown under its own code and flagged | pass |
| P | security advisories are looked up by the stated NX-OS version and listed Critical first; a version that was not fetched says so | pass |
| Q | STP dispute storm (hundreds of `DISPUTE_DETECTED/CLEARED` lines) → one theme per port: counts, VLANs, days, VLANs still open | pass |
| R | a Cisco IOS / IOS-XE (Catalyst) log is recognised and not matched to the NX-OS catalog; its own codes, IOS timestamps, storm / LACP bundling / NTP / Smart Licensing themes | pass |
| S | `show cdp neighbors` + `show port-channel summary` pasted with the log → per-port themes name the members and the neighbour behind them | pass |
| T | a port-channel that lost all members is a theme (how long, which members, why); an outage after a config change is not | pass |
| U | Security & config checks page: advisories sorted by the pasted configuration (feature needed / any configuration / check / not applicable), what the target release closes; an L3VNI with no VLAN (a `vn-segment` typo) is found; a draft rule is read from the CLI check in an advisory page; advisories listed only for the target release are shown as new with the upgrade | pass |
| V | a `show running-config` pasted on the log page is recognised as a configuration (pointed to the Security & config checks page) instead of 600 lines matched as log messages; logs with CDP tables are not taken for a config | pass |
| W | hardening checks from Cisco's NX-OS security guides (SNMP ACL and encryption, NTP authentication, remote logging, AAA accounting and fallback, CoPP, SSH key size, ICMP redirects) and L2 VNIs without a VLAN: all found in a bad config, none in a good one | pass |
| X | a whole SSH session pasted: `show system internal l2fm event-history` traces (E_DEBUG, E_MTS) are set aside as a note, never matched to the catalog; uncoded lines are not matched by similarity when coded syslog lines are present; an EVPN MAC-move incident (L2FM learning disabled, L2RIB duplicate host, permanently frozen MAC, HMM duplicate host IP) becomes one theme with VLANs, MACs, VRFs | pass |
| Y | a switch that reloaded: the boot sequence (configuration restore, vdc online, System ready) becomes one 'Switch reload' theme with reset-reason / NVRAM advice; port-channels, power supplies and adjacencies coming up during the boot are not reported as faults; unsupported transceivers are listed with the ports that are not shut down; themes are ordered by worst severity (most severe first) | pass |
| Z | Cisco guide references (only when `data/docs_index.json.gz` is present): the release train follows the NX-OS version (9.3 → 9.3(x) guides, 10.2 → 10.2(x), 10.6 → 10.6(x)); the 10.6 MAC-move query finds the "permanent freeze" section; a vPC query finds the Interfaces guide; snippets ≤ 250 characters, links only to cisco.com | pass |

Related bugs (`src/evaluate_bugs.py`), same gate:

| Test | What | Result |
|---|---|---|
| G1 | a syslog line quoted in a bug finds that bug in the top 5 (optimistic: query taken from the bug text) | 121/121 |
| G2 | ordinary messages (interface up, config, LLDP) on four NX-OS versions → no bugs | 0 false positives |
| G3 | version status of bugs checked by hand in Cisco Bug Search Tool (fixed in your release, fixed only in a later train, closed without a fix, introduced after your release) | all correct |
| G4 | platform filter: other platforms hidden, the right Nexus 9300 families shown | all correct |
| G5 | a WATCHDOG HIT panic on 9.3(9) finds CSCwd53591 (silent reload due to watchdog timeout, fixed in 9.3(13)) | pass |

Tests H–Z each come from a real fragment from work that the earlier tests did not catch
(memory-error cases, OBFL panic records, a boot console log, an STP dispute storm, a Catalyst log,
a port-channel outage between two Nexus switches and a Catalyst, ten running-configs of core,
border-gateway and leaf switches). Every fix is pinned by
a gate test with the device name replaced.

## Who did what

AI (Claude) wrote the code and the Terraform and helped diagnose errors. I chose the problem and
the data (NX-OS 9.3 used at work), set the requirements from real use (log summary, colleagues'
access, CLI copies), made the architecture decisions, deployed and verified every step, and
tested it on real logs.

## Roadmap

Ordered by value for engineers and for the MLOps practice. Status: planned unless marked.

| # | Item | Value | Blocker / prerequisite |
|---|---|---|---|
| 1 | ~~Known bugs per message + NX-OS version~~ **done**: bug list from public NX-OS release notes (Open/Resolved/Known issues) + manual checks in Bug Search Tool; version- and platform-aware "Possibly related bugs" block; gate G1–G5. Cisco Bug API would give fuller data but needs a PSS/SNTC role | The answer experienced engineers wait days for from TAC | The bug list lives in the private data bucket, never in this repo. The public edition shows release-notes data only, without the manual Bug Search checks |
| 2 | **Similar past cases** from our own closed tickets: export → anonymise → similarity search | Team knowledge nobody else has | Ticket export and company approval; reliable anonymisation of customer data |
| 3 | **LLM summary** (Bedrock) on top of the rule-based summary, grounded in catalog + bugs; evaluation set of real fragments | Coherent "probable cause and next steps" | Bedrock quotas on the account (support case open) |
| 4 | ~~Model monitoring~~ **done** (`terraform/monitoring.tf`): CloudWatch metrics for `needs_review` share, latency, invocations; alarm on growth of unknown messages (data drift) | Shows when the catalog stops matching reality | none |
| 5 | **Feedback loop**: partly done: a "Something wrong? Report it" button on every result writes short feedback to S3 (`terraform/feedback.tf`). Still planned: weekly review → curated rules/catalog → new version via CI | The model improves from real use (like the CLI-prompt fix) | none |
| 6 | **Canary / shadow deployment** with SageMaker production variants (e.g. 10% to the new version) | Classic safe-rollout practice | none |
| 7 | **Pull request workflow**: read-only role, gate + `terraform plan` before merge | Review before deploy | separate OIDC role for `pull_request` |
| 8 | **Russian output**: catalog translated once at build time (Amazon Translate, ~332k characters, commands and codes kept as is), EN/RU switch | Easier for the team | none |
| 9 | **More catalogs**: other NX-OS releases, then Huawei / Junos | Closer to daily support work | source documents per vendor |
| 10 | Housekeeping: actions on Node.js 24, simpler architecture diagram, line-by-line code walkthrough | | none |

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

## Versions

| Version | Change | Gate |
|---|---|---|
| v1 | exact code lookup + TF-IDF similarity | A >= 0.99, B top-1 >= 0.80 |
| v2 | pasted fragments: wrapped lines re-joined, curated rules for `DAEMON-*-SYSTEM_MSG` (mcelog), rule-based summary (groups, themes, actions, Cisco action/explanation conflicts) | + E: 300 synthetic records wrapped at 140 chars must re-join exactly |
| c-a22e9939cb | CLI prompt lines (`host# show logging ...`) and text before the first record are skipped; found on a real 48-record fragment where the prompt became a "needs review" record | + F: a CLI session with prompts must yield exactly the log records |
| c-13cb6faf91 | related Cisco bugs: release-notes bug list, NX-OS version status, platform filter; page fields for version and model | + G1–G4 |
| c-25ffe5bb5d | real-log fixes: mcelog "Fallback Socket" rule, kernel EDAC/MCE lines folded and decoded, glued records split, inner `<<%CODE>>`, status `*_OK` messages, model from text | + H–K |
| c-0aad4db270 | kernel lines never matched to the catalog: grouped by level, problems flagged by keywords; record limit counts only log records | + L |
| c-bc0a60633a | catalog 4898 → 6180 codes: System Messages References 10.2(7)M and 10.6(2)F added for codes missing in 9.3 (VPC, PTP, U6RIB, MRIB, ...); CLI prompt rule narrowed (a wrapped `<2748>` tail looked like a `748>` prompt); NX-OS version also from the boot image name; page: compact header | E caught the prompt bug; D now uses held-out entries |
| c-0a079932f0 | long logs: repeated messages matched once, limit counts different messages; transceiver / link flapping detector (ports, cycles, interval); daemon text without a code; unknown code keeps its own severity and is flagged when matched to another facility; text-only bug matches only for severity 0–4 | + M |
| c-9afa2b69b2 | full OBFL file: panic reason as the headline, reset reasons, exceptions, boot history; a blank line or a rule ends a record; kernel panic lines feed only the kernel theme | + N |
| c-6f435d4e55 | SYSTEM_MSG lines by process; unknown codes keep their own name (other-facility candidates only in the details); 'temp' theme no longer matches 'temporarily' / 'attempting' | + O |
| c-6b02a4e1e9 | advice for kernel panics and reset reasons from Cisco TAC note 221551 (watchdog, parity/PCIe, process crash, power, CLI reload); bugs are also looked up by the panic reason | + G5 |
| c-99f51d41d1 | Cisco security advisories (PSIRT openVuln API) for the stated version on Nexus 9000; optional `psirt.json` in the private bucket | + P |
| c-594aca9b38 | STP dispute storm per port; Cisco IOS / IOS-XE logs recognised (not looked up in the NX-OS catalog, no NX-OS bugs or advisories); storm control, LACP bundling and NTP themes | + Q, R |
| c-5f3efa5a02 | Smart Licensing theme; page: tip inside the log box, visible box border, tighter spacing | R extended |
| c-d0dc46fa18 | neighbours from pasted `show cdp neighbors` / `show port-channel summary`; port-channel outages; dates on the timeline; bug statuses checked by hand in Bug Search Tool (96 bugs, 9.3 and 10.2 trains) | + S, T; G3 extended |
| c-c724acac23 | NX-OS version from the OBFL boot history; new page "Upgrade & security" (`GET /v1/upgrade`): advisories sorted by the pasted configuration, what the target release closes, configuration findings; advisories also fetched for 10.6(1)–10.6(3) | + U |
| c-… / p-… | page renamed "Security & config checks" (`POST /v1/check`), fleet view; themes ordered by worst severity; short advice + one guide link per theme; public edition built from the same code (`--edition public`, version `p-…`); keep-warm and one model-server worker | + V–Z, Y order check; public self-check on `tests/public/*.txt` |

## Known gaps

- Templates with almost no text (e.g. `[chars]`) cannot be told apart without the code.
- Messages missing from Cisco's references are matched to the nearest one with low confidence.
- Kernel lines other than machine-check errors are only sorted into "routine" and "problem" (by level and
  keywords such as panic, Oops, Call Trace); they are not explained.
- The bug list comes from release notes: a bug "open" there can be fixed or closed later. Statuses checked
  by hand in Bug Search Tool override release notes: 96 bugs of the 9.3 and 10.2 trains (Dec 2026);
  9 bugs are not visible to a CCO account without a service contract.
- Without a fix in your train, a later release of that train is assumed to be still affected.
- Wall time of kernel machine-check events is UTC (from the `TIME` field); NX-OS syslog time is the
  device's local time.
- A wrapped continuation that happens to start with a date or `%CODE` is taken as a new record.
- Guide references are found by word overlap (TF-IDF), not by meaning: a theme can get a page that mentions the
  same words but is not the best one, and a theme with no good match gets none (score below 0.20). Only 8 guides
  per release train are indexed; the configuration guides of other features (routing, multicast, QoS) are not.
- The summary is rule-based: it groups and labels, it does not reason about causes (an LLM step could).
- Feedback: both pages end with "Was this answer right?". Only short fields are accepted (page, kind, item id,
  versions, a 500-character comment); the logs and configs themselves are never sent with it.
- Config checks are limited: the page lists what is checked (advisory rules; 12 hardening checks from Cisco's NX-OS
  security guides; 2 VNI consistency checks) and what is not (routing, ACL contents, STP, vPC, QoS, unused ports). "No findings" is not "the configuration is correct".
- Fleet view: up to 50 devices per run; configs are split by the `host# show run` prompt or the `!Command: show running-config`
  header, so a config pasted without either is taken as one device.
- Security & config checks page: the applicability rules cover the advisories listed for 9.3(9), 9.3(16) and 10.6(1)–10.6(4) (Dec 2026). A new advisory
  shows as "check" until a rule is written for it; CI opens a GitHub issue with a draft rule (label `advisory-rule`),
  and a person writes the final rule. Rules read the configuration, not the hardware: line cards,
  user roles and Python rights are not seen.
- IOS / IOS-XE logs are only recognised and grouped: their message texts, bugs and advisories are not looked up.
- Neighbours are known only when `show cdp neighbors` / `show port-channel summary` are pasted with the log;
  correlating logs of several switches is still manual.

## Lessons learned

- Cold starts, measured instead of guessed. The public site answered at once, the internal one took
  about 20 s for the first request. The access log (`latencyMs`) and the endpoint log showed two causes:
  a container restart after idle time (~12 s) and a second gunicorn worker loading the model on its own
  first request (~8 s more). Fix: a keep-warm ping every 5 minutes (Scheduler → Lambda, the model returns
  at once without metrics) and `SAGEMAKER_MODEL_SERVER_WORKERS=1` (with max concurrency 2, one worker is
  enough). Checked afterwards: one "Booting worker" line per container, pings take 250-370 ms.
- Real logs beat synthetic tests. Four real fragments from work in one day exposed seven gaps the
  synthetic gate never saw: a hostname like `SW-6-314` read as a severity or a code, records glued in a
  forwarded e-mail, the real code hidden in `<<%CODE>>`, "power supply ok" counted as a problem, kernel
  boot lines matched to random catalog entries. Each fix now has a gate test built from that fragment.
- The first request after a pause sometimes failed with HTTP 400 at API Gateway while SageMaker metrics
  showed no error. The page now retries once after 3 s and shows the server's error text; the API Gateway
  access log (status codes only, no bodies, added Dec 2026) shows where it fails.

- First CI run: `Could not assume role with OIDC: Not authorized to perform sts:AssumeRoleWithWebIdentity`.
  Repositories created after July 15, 2026 get an immutable `sub` claim with numeric owner and repo IDs
  (`repo:tdm925@37924477/nxos-syslog-mlops@1494828857:...`), not `repo:tdm925/nxos-syslog-mlops:...`.
  IDs from `GET https://api.github.com/repos/tdm925/nxos-syslog-mlops` (`owner.id`, `id`).

- The evaluation gate caught a real bug in v2 before deployment: re-joining wrapped lines lost the
  space when the wrap fell right after one (`E_wrapped_lines_rejoined: false`, build refused).

- `ModuleNotFoundError: No module named 'inference'` (endpoint Failed after ~9 min).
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
