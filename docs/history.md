# History, limits and plans

Model versions, known gaps, the roadmap and everything learned along the way.

[← back to README](../README.md)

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
