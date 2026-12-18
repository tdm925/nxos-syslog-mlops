"""Gate for the bug knowledge base (tests G1-G5). Writes data/eval_bugs.json.

G1  a syslog line quoted in a bug (severity 0-4) finds that bug in the top 5 candidates.
    Optimistic: the query comes from the bug text itself. Real log -> bug pairs are still to be added.
G2  ordinary messages (interface up, config, LLDP ...) on the fleet's versions give no bugs.
G3  version status of bugs checked by hand in Cisco Bug Search Tool.
G4  platform filter: other platforms hidden, the fleet's families and Cloud Scale shown.

Usage (from repo root): python src/evaluate_bugs.py
"""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from bugs import BugMatcher, version_status, bug_platforms, platform_match, model_family  # noqa: E402

KB = Path('data/nxos-bugs-kb.json')
FLEET_MODELS = ['N9K-C93180YC-EX', 'N9K-C93180YC-FX', 'N9K-C93180YC-FX3', 'N9K-C93240YC-FX2',
                'N9K-C93360YC-FX2', 'N9K-C9336C-FX2', 'N9K-C9348GC-FXP', 'N9K-C9348GC-FX3']
FLEET_VERSIONS = ['9.3(9)', '9.3(16)', '10.2(5)', '10.6(4)']

bm = BugMatcher.load(KB)
by_id = {b['id']: i for i, b in enumerate(bm.bugs)}

# G1
QUOTED = re.compile(r'%?([A-Z][A-Z0-9_]+-[0-4]-[A-Z][A-Z0-9_]+)\s*:?\s*([^|]{0,160})')
hit = total = 0
for i, b in enumerate(bm.bugs):
    m = QUOTED.search(' '.join([b['headline'], b['symptoms'], b['conditions'], b['further']]))
    if m:
        total += 1
        hit += i in [c[0] for c in bm.candidates(m[1], m[1] + ' ' + m[2])[:5]]

# G2
BENIGN = [
    '%ETHPORT-5-IF_UP: Interface Ethernet1/10 is up in mode access',
    '%ETHPORT-5-IF_DOWN_ADMIN_DOWN: Interface Ethernet1/10 is down (Administratively down)',
    '%VSHD-5-VSHD_SYSLOG_CONFIG_I: Configured from vty by admin on 10.1.1.1@pts/0',
    '%AUTHPRIV-6-SYSTEM_MSG: pam_unix(dcos_sshd:session): session opened for user admin',
    '%ETHPORT-5-SPEED: Interface Ethernet1/10, operational speed changed to 10 Gbps',
    '%ETHPORT-5-IF_DUPLEX: Interface Ethernet1/10, operational duplex mode changed to Full',
    '%LLDP-5-SERVER_ADDED: Server with Chassis ID 0050.5689.1234 Port ID eth0 on local port Eth1/10 has been discovered',
    '%ETH_PORT_CHANNEL-5-PORT_UP: port-channel10: Ethernet1/1 is up',
]
false_pos = []
for line in BENIGN:
    code = re.search(r'([A-Z_]+-\d-[A-Z_]+)', line)[1]
    for v in FLEET_VERSIONS:
        for r in bm.match(code, line, v, FLEET_MODELS):
            false_pos.append(f'{v} {code} -> {r["id"]}')

# G3 (expected values from manual BST checks, 2026-12-15 and 2026-12-18)
EXPECT_STATUS = [
    ('CSCwf08452', '9.3(16)', 'affects_fixed_later', '10.2(7)'),
    ('CSCwf08452', '10.2(5)', 'affects_fixed_later', '10.2(7)'),
    ('CSCwf08452', '10.6(4)', None, None),
    ('CSCwf37269', '10.2(5)', 'affects_fixed_later', '10.2(7)'),
    ('CSCwe08697', '9.3(16)', 'terminated', None),
    ('CSCvy82116', '9.3(9)', 'fixed', '9.3(9)'),
    ('CSCwb63840', '9.3(9)', 'affects_fixed_later', '10.2(4)'),
    ('CSCvx56768', '9.3(9)', 'affects_fixed_later', '10.1(2)'),  # no 9.3 fix: later 9.3 assumed affected
    ('CSCvs55073', '9.3(9)', 'fixed', None),  # 'Fixed', no release listed, only 9.3(3) affected
    ('CSCwc83676', '9.3(9)', None, None),     # affected 9.3(10) only, fixed 9.3(11)
    ('CSCwe01850', '9.3(11)', 'terminated', None),   # Duplicate: closed without a fix
    ('CSCwf53532', '9.3(16)', 'possibly_open', None),  # Open: stays for later releases
    ('CSCwe08697', '10.2(5)', None, None),
    ('CSCwq30014', '10.6(4)', 'terminated', None),
    ('CSCwq30014', '9.3(16)', None, None),
    ('CSCwj48097', '10.6(4)', 'possibly_open', None),
]
g3_fail = [f'{b} {v}: got {version_status(bm.bugs[by_id[b]], v)}, want {(s, f)}'
           for b, v, s, f in EXPECT_STATUS if version_status(bm.bugs[by_id[b]], v) != (s, f)]

# G4
my_fams = {model_family(m) for m in FLEET_MODELS}
EXPECT_PLATFORM = [('CSCwv93054', False), ('CSCwr84408', False), ('CSCwr55119', False),
                   ('CSCwe08697', False), ('CSCwf08452', True), ('CSCwf37269', True)]
g4_fail = [f'{b}: got {platform_match(bug_platforms(bm.bugs[by_id[b]]), my_fams)}, want {want}'
           for b, want in EXPECT_PLATFORM
           if platform_match(bug_platforms(bm.bugs[by_id[b]]), my_fams) is not want]

# G5: a watchdog kernel panic on 9.3(9) finds the silent-reload watchdog bug fixed in 9.3(13) (TAC note 221551)
_g5 = bm.match('', 'Kernel panic - not syncing: WATCHDOG HIT. Unexpected reload. Reload due to watchdog timeout '
                   '(software hang).', '9.3(9)', ['N9K-C93360YC-FX2'], top=5)
g5_ok = any(b['id'] == 'CSCwd53591' and b['status'] == 'affects_fixed_later' for b in _g5)

report = {
    'bugs_in_kb': len(bm.bugs),
    'G1_quoted_line_recall_at5': round(hit / total, 3), 'G1_n': total,
    'G2_benign_false_positives': len(false_pos), 'G2_details': false_pos,
    'G3_status_failures': g3_fail,
    'G4_platform_failures': g4_fail,
    'G5_watchdog_panic_bug': g5_ok,
}
print(json.dumps(report, indent=1))
json.dump(report, open('data/eval_bugs.json', 'w'), indent=1)
