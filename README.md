# Ariadna: ML-powered log and config assistant for Cisco Nexus 9000

**Paste a Cisco Nexus 9000 log or running-config. Get what it means, what to do, and which security advisories really apply.**

**Try the public demo:** [Log explainer](https://nnx4bhf35i.execute-api.eu-north-1.amazonaws.com/v1/) · [Security & config checks](https://nnx4bhf35i.execute-api.eu-north-1.amazonaws.com/v1/upgrade) · [How it works (PDF, 4 pages)](docs/Ariadna-public-demo.pdf).
No sign-up and no key. Press "Load an example", or paste your own text. Nothing you paste is stored or logged.

> *Ariadne gave Theseus a thread to find his way out of the Labyrinth. This tool is a thread through thousands
> of log lines to the cause, and through dozens of advisories to the ones that apply.*

## What it does

<table>
<tr>
<th width="50%">Logs: syslog, <code>show logging onboard</code>, console, kernel output</th>
<th width="50%">Configs: <code>show running-config</code>, one switch or many</th>
</tr>
<tr valign="top">
<td>

- events grouped into themes, most severe first, on one timeline
- each theme explained in 1–2 lines, with a link to the right Cisco guide
- Cisco bugs that may match the device's NX-OS version and platform

</td>
<td>

- configuration findings: SNMP, NTP, AAA, CoPP, SSH, logging, VXLAN consistency
- Cisco security advisories for the version, sorted by what the config really uses
- what an upgrade to a target release would close

</td>
</tr>
<tr valign="top">
<td><img src="docs/log-explainer.png" alt="Log explainer: built-in example with MAC moves, a port-channel down and failed logins"></td>
<td><img src="docs/config-checks.png" alt="Security &amp; config checks: NX-OS 9.3(9), target 9.3(16), findings first, then the advisories that apply"></td>
</tr>
</table>

Both screenshots are the built-in examples of the public demo (synthetic, anonymised data), cropped to the result.

## Why

Support engineers paste logs and configs from customer switches every day. Cisco documents every message,
bug and advisory, but across thousands of pages per release, and real logs are messy: wrapped lines, CLI
prompts, records glued in a forwarded e-mail, kernel output no Cisco reference covers. Ariadna gives a first
answer in seconds. It runs in two editions: an internal one for the support team (personal API keys) and a
public demo with no key ([differences](docs/operations.md#public-edition)).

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

## Quality

Every build runs an evaluation gate of 30 tests (A–Z and G1–G5): exact match 100%, top-1 85.9% on lines
without a code, 121/121 bugs found from their own syslog line, 0 false bug matches on ordinary messages. Most
tests come from real fragments from work, with device names replaced. A failing test stops the deploy.
Details: [docs/evaluation.md](docs/evaluation.md).

## Who did what

AI (Claude) wrote the code and the Terraform and helped diagnose errors. I chose the problem and
the data (NX-OS 9.3 used at work), set the requirements from real use (log summary, colleagues'
access, CLI copies), made the architecture decisions, deployed and verified every step, and
tested it on real logs.

## Lessons learned (top 3)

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
- First CI run: `Could not assume role with OIDC: Not authorized to perform sts:AssumeRoleWithWebIdentity`.
  Repositories created after July 15, 2026 get an immutable `sub` claim with numeric owner and repo IDs
  (`repo:tdm925@37924477/nxos-syslog-mlops@1494828857:...`), not `repo:tdm925/nxos-syslog-mlops:...`.
  IDs from `GET https://api.github.com/repos/tdm925/nxos-syslog-mlops` (`owner.id`, `id`).


More: [docs/history.md](docs/history.md#lessons-learned).

## More documentation

| | |
|---|---|
| [docs/evaluation.md](docs/evaluation.md) | all gate tests and results |
| [docs/operations.md](docs/operations.md) | file layout, CI/CD, manual deploy, data sources, API, public edition, costs |
| [docs/history.md](docs/history.md) | model versions, known gaps, roadmap, all lessons learned |
| [docs/Ariadna-public-demo.pdf](docs/Ariadna-public-demo.pdf) | the public demo described for engineers (4 pages) |
