# Evaluation

The evaluation gate runs on every build; a failing test stops the deploy.

[← back to README](../README.md)

## Gate tests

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

