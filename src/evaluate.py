import json, random, re, collections
import numpy as np
from matcher import Matcher, build_catalog, normalize, runtime_catalog

random.seed(7)
rows = json.load(open('data/nxos_syslog.json'))
SRC93 = {'nxos-9.3(10)', 'nxos-routing-9.3(5)'}
cat = runtime_catalog(rows)
m = Matcher(cat)

CHARS = ['Ethernet1/12', 'Ethernet1/49', 'port-channel10', 'Vlan100', 'vrf default', 'bgp', 'up', 'down',
         'admin', 'failed', 'module 1', 'linecard', 'sup', 'timeout', '10.1.1.1', 'ok']
def fill(t):
    t = re.sub(r'\[chars\]', lambda _: random.choice(CHARS), t)
    t = re.sub(r'\[dec\]', lambda _: str(random.randint(0, 4096)), t)
    t = re.sub(r'\[hex\]', lambda _: hex(random.randint(0, 65535)), t)
    t = re.sub(r'\[ipaddr\]', '192.168.1.10', t)
    return t.replace('[no]', '3')

def line(e, with_code=True):
    ts = '2026 Dec 12 10:15:%02d N9K-LEAF01 ' % random.randint(0, 59)
    msg = fill(e['message'])
    return ts + (f"%{e['code']}: {msg}" if with_code else msg)

# entries whose normalized text is identical are indistinguishable without the code
text_groups = collections.defaultdict(set)
for e in cat:
    text_groups[normalize(e['message'])].add(e['code'])

def ok(e, res, k):
    good = text_groups[normalize(e['message'])] | {e['code']}
    return any(r['code'] in good for r in res['results'][:k])

sample = random.sample(cat, 1000)
A = np.mean([m.match(line(e))['results'][0]['code'] == e['code'] for e in sample])
B = [m.match(line(e, False)) for e in sample]
B1 = np.mean([ok(e, r, 1) for e, r in zip(sample, B)])
B3 = np.mean([ok(e, r, 3) for e, r in zip(sample, B)])
informative = [i for i, e in enumerate(sample) if len(normalize(e['message']).split()) >= 4]
B1i = np.mean([ok(sample[i], B[i], 1) for i in informative])

# cross-version: 10.4(4)M lines, code known in 9.3 but template text changed
cat93 = build_catalog(rows, SRC93)          # the 9.3 references only, without the 10.x supplements
codes93 = {e['code'] for e in cat93}
cat93_text = {(e['code'], e['message']) for e in cat93}
changed = [r for r in rows if r['source'] == 'nxos-10.4(4)M' and r['code'] in codes93 and (r['code'], r['message']) not in cat93_text]
# simulate a renamed mnemonic: same text, code unknown to the 9.3 catalog
C1 = np.mean([m.match(line(dict(e, code=e['facility'] + '-' + str(e['severity']) + '-X' + e['mnemonic']))) ['results'][0]['code'] == e['code'] for e in changed])
# open set: codes that exist only in 10.4 -> confidence should be lower than for known messages
# held out: 500 catalog entries removed, the matcher must be less confident on them than on known messages
held = random.sample(cat, 500)
held_codes = {e['code'] for e in held}
m_hold = Matcher([e for e in cat if e['code'] not in held_codes])
conf_new = [m_hold.match(line(e, False))['confidence'] for e in held]
conf_known = [r['confidence'] for r in B]

# E. pasted fragments: terminal wraps long lines at a fixed width, often mid-word
from summarize import split_records, apply_curated, classify_kernel
frag = [line(e) for e in random.sample(cat, 300)]
wrapped = '\n'.join(part for l in frag for part in [l[i:i + 140] for i in range(0, len(l), 140)])
joined = split_records(wrapped, limit=1000)
E_ok = len(joined) == len(frag) and all(a == b for a, b in zip(joined, frag))

# F. copied from a CLI session: the prompt line with its command (wrapped too) is not a record
cmd = 'LEAF-TEST-01# show logging logfile | i "mcelog|MCE|correct|uncorrect|threshold|DEVICE_TEST|MCE_24HR_FAIL"'
wrap = lambda l: [l[i:i + 140] for i in range(0, len(l), 140)]
session = wrap(cmd) + [p for l in frag[:20] for p in wrap(l)] + ['LEAF-TEST-01(config)# end'] + \
          [p for l in frag[20:40] for p in wrap(l)]
F_ok = split_records('\n'.join(session), limit=1000) == frag[:40]

# H. real mcelog wordings seen in the field go to curated rules, not to a look-alike catalog entry
H_LINES = {
    '2024 Aug 14 07:18:44.018 LEAF-TEST-01 %DAEMON-3-SYSTEM_MSG: Fallback Socket memory error count 79 '
    'exceeded threshold: 175 in 24h - mcelog': 'MCELOG_SOCKET_THRESHOLD',
    '2024 Aug 14 07:18:44.019 LEAF-TEST-01 %DAEMON-3-SYSTEM_MSG: Location: SOCKET:0 CHANNEL:? DIMM:? [] '
    '- mcelog': 'MCELOG_LOCATION',
}
H_ok = all(rule in apply_curated(l, m.match(l))['results'][0]['code'] for l, rule in H_LINES.items())
# the same lines pasted from a terminal: wrapped mid-word, a command prompt before and a bare prompt after
H_paste = ('LEAF-TEST-01#  sh logg last 5000 | i mce\n'
           '2024 Aug 14 07:18:44.018 LEAF-TEST-01 %DAEMON-3-SYSTEM_MSG: Fallback Socket memory error count 79 \n'
           'exceeded threshold: 175 in 24\nh - mcelog\n'
           '2024 Aug 14 07:18:44.019 LEAF-TEST-01 %DAEMON-3-SYSTEM_MSG: Location: SOCKET:0 CHANNEL:? DIMM:? [] - mcelog\n'
           'LEAF-TEST-01#')
H_ok = H_ok and split_records(H_paste) == list(H_LINES)
# severity comes from the code, also when the hostname contains "-6-"
H_host = '2024 Aug 14 07:18:44.019 SW-VOL-6-319 %DAEMON-3-SYSTEM_MSG: Location: SOCKET:0 CHANNEL:? DIMM:? [] - mcelog'
H_ok = H_ok and apply_curated(H_host, m.match(H_host))['results'][0]['severity'] == 3

# I. Linux kernel EDAC lines from an OBFL stack trace: folded into events, decoded, all curated
I_text = ('LEAF-TEST-01# show logging onboard stack-trace\n    Module:  1\n'
          '        STACK TRACE GENERATED AT Wed Aug 14 03:10:55 2024 MSK\nPanic#2 Part9\n'
          '<7>[58873454.159445] EDAC sbridge MC0: TSC 0 \n'
          '<7>[58873454.159447] EDAC sbridge MC0: ADDR 13c880000 EDAC sbridge MC0: MISC 90002000200008c \n'
          '<7>[58873454.159452] EDAC sbridge MC0: PROCESSOR 0:50663 TIME 1723396835 SOCKET 0 APIC 0\n' +
          ''.join('<7>[58873454.1595%02d] EDAC sbridge MC0: HANDLING MCE MEMORY ERROR\n'
                  '<7>[58873454.1595%02d] EDAC sbridge MC0: CPU 0: Machine Check Event: 0 Bank 10: 8c000040000800c1\n'
                  '<7>[58873454.1595%02d] EDAC sbridge MC0: TSC 0 \n'
                  '<7>[58873454.1595%02d] EDAC sbridge MC0: ADDR 13c881000 EDAC sbridge MC0: MISC 90000200020008c \n'
                  '<7>[58873454.1595%02d] EDAC sbridge MC0: PROCESSOR 0:50663 TIME 1723396835 SOCKET 0 APIC 0\n'
                  % (5 * i, 5 * i + 1, 5 * i + 2, 5 * i + 3, 5 * i + 4) for i in range(3)))
I_recs = split_records(I_text)
I_res = [apply_curated(r, m.match(r))['results'][0] for r in I_recs]
I_ok = (len(I_recs) == 4 and all('EDAC_MCE_MEMORY' in x['code'] and x['severity'] == 3 for x in I_res)
        and 'corrected memory scrubbing error, channel 1' in I_recs[1])

# J. records glued together without line breaks (forwarded e-mail), free text before them
J_text = ('Добрый день. На устройстве N9K-C93240YC-FX2 (LEAF-TEST-02) появились ошибки в логе:\n'
          'LEAF-TEST-02# show logg last 1000 | i DIMM2024 Jan 19 07:31:20.678 LEAF-TEST-02 %DAEMON-3-SYSTEM_MSG: '
          'Location: SOCKET:0 CHANNEL:? DIMM:? [] - mcelog\n'
          '2024 Jan 20 07:21:54.648 LEAF-TEST-02 %DAEMON-3-SYSTEM_MSG: Location: SOCKET:0 CHANNEL:? DIMM:? [] - '
          'mcelog2024 Jan 21 00:03:17.068 LEAF-TEST-02 %DAEMON-3-SYSTEM_MSG: Location: SOCKET:0 CHANNEL:? \n'
          'DIMM:? [] - mcelog\n'
          '2024 Jan 21 19:07:43.493 LEAF-TEST-02 %DAEMON-3-SYSTEM_MSG: Location: SOCKET:0 CHANNEL:? DIMM:? [] - '
          'mcelog2024 Jan 23 09:16:36.239 LEAF-TEST-02 %DAEMON-3-SYSTEM_MSG: Location: SOCKET:0 CHANNEL:? DIMM:? [] - mcelog')
J_recs = split_records(J_text)
J_ok = (len(J_recs) == 5 and all(r.endswith('DIMM:? [] - mcelog') for r in J_recs)
        and all('MCELOG_LOCATION' in apply_curated(r, m.match(r))['results'][0]['code'] for r in J_recs))

# K. boot console log: OK messages are not problems, inner <<%CODE>>, code without a colon,
#    kernel "[ secs] mce: [Hardware Error]" line decoded, hostname with "-6-" is not a code
K_text = ('Starting mcelog daemon\nethernet switching mode Thu Feb  1 12:38:31 MSK 2024\n'
          'Feb  1 12:38:35 %FW_APP-2-FIRMWARE_IMAGE_LOAD_SUCCESS No Firmware needed for Non SR card.\n'
          '2024 Feb  1 12:38:38.166 SW-VOL-6-314 %$ VDC-1 %$ %PLATFORM-2-PS_OK: Power supply 1 ok (Serial number X)\n'
          '2024 Feb  1 12:38:38.166 SW-VOL-6-314 %$ VDC-1 %$ %PLATFORM-2-PS_FANOK: Fan in Power supply 1 ok\n'
          '2024 Feb  1 12:38:40.066 SW-VOL-6-314 %$ VDC-1 %$  %USER-2-SYSTEM_MSG: <<%USBHSD-2-MOUNT>> logflash: online  - usbhsd\n'
          '2024 Feb  1 12:38:41.247 SW-VOL-6-314 %$ VDC-1 %$  %DAEMON-2-SYSTEM_MSG: <<%ASCII-CFG-2-CONF_CONTROL>> Binary restore - ascii-cfg[18471]\n'
          '[   61.890811] mce: [Hardware Error]: CPU 0: Machine Check Exception: 0 Bank 7: 8c00004000010091\n')
K_recs = split_records(K_text)
K_codes = [apply_curated(r, m.match(r))['results'][0]['code'] for r in K_recs]
K_ok = (K_codes[:5] == ['FW_APP-2-FIRMWARE_IMAGE_LOAD_SUCCESS (STATUS_OK)', 'PLATFORM-2-PS_OK', 'PLATFORM-2-PS_FANOK',
                        'USBHSD-2-MOUNT', 'ASCII-CFG-2-CONF_CONTROL']
        and K_codes[5] == 'KERNEL (EDAC_MCE_MEMORY)' and 'corrected memory read error, channel 1' in K_recs[5])

# L. kernel boot output from an OBFL stack trace: not matched against the catalog, grouped by level, no review,
#    "panic=5" in the command line is not a problem; a real panic line is
L_text = ('switch# show logging onboard stack-trace\n        STACK TRACE GENERATED AT Thu Feb  1 12:00:03 2024 UTC\n'
          'Panic#1 Part7\n<6>[    0.000000] Initializing cgroup subsys cpuset\n'
          '<6>[    0.000000] Command line:  console=ttyS0,9600n8nn  quiet  ksimg=bootflash:/nxos.9.3.9.bin rw root=/dev/ram0 pan\n'
          'ic=5 quiet mtdparts=physmap-flash.0:512k(mtdoops) mtdoops.dump_oops=0\n<4>[    0.000000] ACPI: RSDP 0x000000007929F000 000024 (v02 ALASKA)\n'
          '<7>[    0.000000] MTRR default type: write-back\nPanic#1 Part6\n'
          '<6>[    0.239792] pci 0000:ff:1e.3: [Firmware Bug]: reg 0x10: invalid BAR (can\'t size)\n'
          '<0>[  812.000000] Kernel panic - not syncing: Fatal exception\nswitch#')
L_recs = split_records(L_text, limit=5000)
L_codes = [classify_kernel(r)['results'][0]['code'] for r in L_recs]
from summarize import version_from_text
L_ver = (version_from_text(L_text) == '9.3(9)' and version_from_text('boot nxos64-cs.10.2.5.M.bin') == '10.2(5)'
         and version_from_text('  NXOS: version 9.3(16)\n ksimg=bootflash:/nxos.9.3.9.bin') == '9.3(16)')
L_ok = L_ver and (len(L_recs) == 6 and L_codes == ['KERNEL (info)', 'KERNEL (info)', 'KERNEL (warning)', 'KERNEL (debug)',
                                         'KERNEL (info)', 'KERNEL (problem)'] and 'Part6' not in ' '.join(L_recs))

# M. a long real log: repeated messages matched once (no 200-record cut), daemon text without a code,
#    transceiver flapping on two ports found as a pattern
from datetime import datetime as _dt, timedelta as _td
def _l(t, body):
    return t.strftime('%Y %b %d %H:%M:%S.000') + ' LEAF-TEST-03 ' + body
_t0 = _dt(2025, 9, 19, 7, 36, 9)
M_lines = [_l(_t0, '%PLATFORM-2-PS_OK: Power supply 1 ok (Serial number X)'),
           _l(_t0, 'stp: Please note that spanning tree port type is changed to "network" port type on vPC peer-link.')]
M_lines += [_l(_t0 + _td(seconds=40), f'%ETHPORT-5-IF_DOWN_NONE: Interface Ethernet1/{i} is down (Transceiver Absent)')
            for i in range(1, 301)]
for c in range(6):
    for port in ('49', '50'):
        t = _t0 + _td(minutes=50 + 2.5 * c)
        M_lines += [_l(t, f'%ETHPORT-5-IF_HARDWARE: Interface Ethernet1/{port}, hardware type changed to No-Transceiver'),
                    _l(t, f'%ETHPORT-5-IF_DOWN_NONE: Interface Ethernet1/{port} is down (Transceiver Absent)'),
                    _l(t + _td(seconds=5), f'%ETHPORT-5-IF_HARDWARE: Interface Ethernet1/{port}, hardware type changed to 1G')]
from summarize import classify_nocode, flapping
M_recs = split_records('LEAF-TEST-03# show logging logfile\n' + '\n'.join(M_lines) + '\nLEAF-TEST-03#', limit=5000)
M_flap = flapping(M_recs)
from summarize import adjust_unknown_code
_im = '2025 Sep 19 07:36:43.739 LEAF-TEST-03 %IM-5-IM_INTF_STATE: mgmt0 is DOWN in vdc 1'
_im_r = adjust_unknown_code(_im, m.match(_im))
M_ok = (_im_r['needs_review'] and _im_r['results'][0]['severity'] == 5) and (len(M_recs) == len(M_lines) and classify_nocode(M_recs[1]) is not None and classify_nocode(M_recs[0]) is None
        and set(M_flap) == {'Ethernet1/49', 'Ethernet1/50'} and M_flap['Ethernet1/49']['count'] == 6
        and M_flap['Ethernet1/49']['interval_s'] == 150)

# N: full 'show logging onboard' — panic reason, then OBFL sections after a blank line (not glued to the last kernel record)
from summarize import obfl_facts, obfl_notes, split_records
N_text = '''LEAF-TEST-01# show logging onboard
**************************************************************
        STACK TRACE GENERATED AT Thu Sep 18 19:21:48 2025 MSK
**************************************************************
Panic#1 Part1
<6>[127643.589194] WDT last punched at 127634833346781
<0>[127643.589211] nxos_panic: Kernel panic - not syncing: WATCHDOG HIT
<6>[127643.681040] CPU: 0 PID: 0 Comm: swapper/0 Tainted: P           O    4.1.21-WR8.0.0.28-standard #1

----------------------------
OBFL Exception Log
----------------------------
System Errorcode  : 0x40380024 PS_CAPACITY_CHANGE: PowerSupply changed capacity (possibly power cord removal/insertion)
Error Type        : Warning
Time              : Fri Aug 29 12:55:31 2025

Thu Sep 18 19:32:07 2025:  Card Uptime Record
-------------------------------------
Uptime: 140, 0 days 0 hour(s) 2 minute(s) 20 second(s)
Reset Reason: Unknown (0)

Wed Sep 17 07:56:36 2025:  Card Uptime Record
-------------------------------------
Uptime: 81, 0 days 0 hour(s) 1 minute(s) 21 second(s)
Reset Reason: Reset Requested by CLI command reload (9)

Boot History Record
-------------------------------------------------------------------------------
1    N9K-C93360YC-FX2 1   08/20/25 11:05:00 08/20/25 11:27:48  03:22:48 03:02:35 9.3(2)
2    N9K-C93360YC-FX2 1   08/20/25 11:30:23 NA                 04:49:00 NA       9.3(9)
3    N9K-C93360YC-FX2 1   08/20/25 12:46:00 NA                 03:33:23 NA       9.3(9)
--------------------------------------------------------
UPTIME SUMMARY INFORMATION
--------------------------------------------------------
First power on        : 08/20/25 11:05:00
Total uptime          : 6 hours 5 minutes 28 seconds
Total downtime        : 2 minutes 35 seconds
Number of resets      : 1
'''
N_f = obfl_facts(N_text)
N_recs = split_records(N_text)
N_ok = (N_f.get('panic', {}).get('reason') == 'WATCHDOG HIT' and N_f['panic'].get('wdt_gap_s') == 8.8
        and N_f.get('resets', {}).get('known') == [('Reset Requested by CLI command reload (9)', 1)]
        and [e['code'] for e in N_f.get('exceptions', [])] == ['PS_CAPACITY_CHANGE']
        and N_f.get('boots', {}).get('versions') == ['9.3(2)', '9.3(9)']
        and N_f.get('boots', {}).get('last_version') == '9.3(9)'
        and N_f.get('uptime_summary', {}).get('resets') == 1
        and any('do not match' in n for n in obfl_notes(N_f))
        and not any('Card Uptime' in r or 'Errorcode' in r for r in N_recs))

# O: free-text SYSTEM_MSG lines are not matched to the catalog; an unknown code from another facility keeps its own code
from summarize import classify_sysmsg, adjust_unknown_code as _adj
_o1 = classify_sysmsg('2025 Sep 19 07:36:12.598 LEAF-TEST-01 %USER-3-SYSTEM_MSG: Failed to open file: No such file or directory  - securityd')
_o2 = classify_sysmsg('2025 Sep 19 07:36:15.972 LEAF-TEST-01 %CRON-3-SYSTEM_MSG: cannot exec process: Resource temporarily unavailable - incrond[19715]')
_o3 = classify_sysmsg('2025 Sep 19 07:36:10.670 LEAF-TEST-01  %USER-2-SYSTEM_MSG: <<%USBHSD-2-MOUNT>> logflash: online  - usbhsd')
_ol = '2025 Sep 19 07:36:43.577 LEAF-TEST-01 %CARDCLIENT-2-FPGA_BOOT_PRIMARY: IOFPGA booted from Primary'
_om = _adj(_ol, m.match(_ol, k=3))
_o4 = classify_sysmsg('2025 Nov  2 14:16:41.688 LEAF-TEST-01 %USER-3-SYSTEM_MSG: Failed to open file: No such file or '
                      'directory  - securityd (message repeated 1 time)')
_th = __import__('summarize').THEMES
_o5 = [n for n, rx, _ in _th if rx.search('OSPF-5-ADJCHANGE ospf-CORE [23932] Nbr 10.0.0.1 on Ethernet1/52 went DOWN')]
_o6 = [n for n, rx, _ in _th if rx.search('SYSTEM_MSG (dcos_sshd) pam_aaa:Authentication failed from 10.0.0.4')]
O_ok = (_o4 and _o4['results'][0]['code'] == 'SYSTEM_MSG (securityd)' and _o5 == ['Routing adjacencies']
        and _o6 == ['Logins / AAA'] and _o1 and _o1['results'][0]['code'] == 'SYSTEM_MSG (securityd)' and _o1['results'][0]['severity'] == 3
        and _o2 and _o2['results'][0]['code'] == 'SYSTEM_MSG (incrond)' and _o3 is None
        and _om['results'][0]['code'] == 'CARDCLIENT-2-FPGA_BOOT_PRIMARY' and _om['needs_review']
        and _om['results'][0]['severity'] == 2)

# P: security advisories are looked up by the stated version and sorted Critical first
from summarize import psirt_summary
_pd = {'fetched': '2026-12-17', 'versions': {'9.3(9)': [
    {'id': 'a-med', 'sir': 'Medium', 'published': '2024-01-01'}, {'id': 'a-crit', 'sir': 'Critical', 'published': '2026-10-07'},
    {'id': 'a-high', 'sir': 'High', 'published': '2025-02-26'}]}}
_pd['errors'] = {'10.2(5)': '10.2(5)F: HTTP 406 {"errorCode":"INVALID_NXOS_VERSION"}'}
_p1, _p2 = psirt_summary(_pd, '9.3(9)'), psirt_summary(_pd, '10.2(5)')
P_ok = (_p1['total'] == 3 and [a['id'] for a in _p1['items']] == ['a-crit', 'a-high', 'a-med']
        and list(_p1['counts']) == ['Critical', 'High', 'Medium'] and _p2['available'] is False and 'no data' in _p2['note']
        and psirt_summary(None, '9.3(9)') is None)

# Q: STP dispute storm per port: VLAN count, detected/resolved, VLANs still open at the end
from summarize import stp_disputes
_q = stp_disputes([
    '2025 Nov 14 12:59:57.103 LEAF-TEST-01 %STP-2-DISPUTE_DETECTED: Dispute detected on port port-channel10 on VLAN1128.',
    '2025 Nov 14 12:59:57.108 LEAF-TEST-01 %STP-2-DISPUTE_DETECTED: Dispute detected on port port-channel10 on VLAN0001.',
    '2025 Nov 14 12:59:58.849 LEAF-TEST-01 %STP-2-DISPUTE_CLEARED: Dispute resolved for port port-channel10 on VLAN1128.'])
Q_ok = (list(_q) == ['port-channel10'] and _q['port-channel10']['detected'] == 2
        and _q['port-channel10']['cleared'] == 1 and _q['port-channel10']['open'] == [1]
        and _q['port-channel10']['vlans'] == [1, 1128])

# R: an IOS / IOS-XE (Catalyst) log is recognised and not matched to the NX-OS catalog; storm/LACP/NTP themes
from summarize import detect_platform, classify_ios, record_meta, THEMES
_r_lines = ['Nov 14 2025 12:59:50.019 MSK: %STORM_CONTROL-3-FILTERED: A Multicast storm detected on Gi2/0/41.',
            'Nov 14 2025 13:00:43.646 MSK: %LINEPROTO-5-UPDOWN: Line protocol on Interface Te2/1/2, changed state to down',
            'Nov 14 2025 13:00:51.369 MSK: %ETC-5-L3DONTBNDL2: Te2/1/2 suspended: LACP currently not enabled on the remote port.',
            '.Nov 14 2025 13:04:18.743 MSK: NTP Core (NOTICE): Clock synchronization lost.']
R_ok = (detect_platform(_r_lines) == 'ios' and detect_platform([N_text]) == 'nxos'
        and classify_ios(_r_lines[0])['results'][0]['code'] == 'STORM_CONTROL-3-FILTERED'
        and classify_ios(_r_lines[3])['results'][0]['code'] == 'NTP (IOS text)'
        and record_meta(_r_lines[3])[0] is not None and record_meta(_r_lines[3])[0].year == 2025
        and any(n == 'Smart Licensing' and rx.search('SMART_LIC-3-COMM_FAILED') for n, rx, _ in THEMES))

# S: 'show cdp neighbors' + 'show port-channel summary' in the paste name what is behind a disputed port
from summarize import neighbor_context, annotate_neighbors
_s_raw = """LEAF-TEST-01# show cdp neigh
Device-ID          Local Intrfce  Hldtme Capability  Platform      Port ID
ACCESS-TEST-01.example.net
                    Eth1/2         165    S I       C9300L-48T-4X Ten2/1/1
esx-test-01.example.net Eth1/4  164    S         VMware ESXi   vmnic3
ACCESS-TEST-01.example.net
                    Eth1/47        140    S I       C9300L-48T-4X Ten1/1/2
SPINE-TEST-01(FDO00000000)
                    Eth1/53        156    R S I s   N9K-C93180YC- Eth1/53

Total entries displayed: 4
LEAF-TEST-01# show port-ch summ
10    Po10(SU)    Eth      LACP      Eth1/2(P)    Eth1/47(P)
200   Po200(SU)   Eth      LACP      Eth1/4(P)
"""
_s_ctx = neighbor_context(_s_raw)
_s_sum = annotate_neighbors({'themes': [{'theme': 'STP dispute on port-channel10', 'pattern': True, 'advice': ''}],
                             'notes': []}, _s_ctx)
S_ok = (_s_ctx.get('po10') == 'Eth1/2, Eth1/47 \u2192 ACCESS-TEST-01 (C9300L-48T-4X; Ten2/1/1, Ten1/1/2)'
        and _s_ctx.get('eth1/4') == 'esx-test-01 (VMware ESXi, vmnic3)'
        and _s_ctx.get('eth1/53', '').startswith('SPINE-TEST-01 (')
        and 'ACCESS-TEST-01' in _s_sum['themes'][0]['theme'] and len(_s_sum['notes']) == 1
        and neighbor_context('2026 Dec 12 09:41:07 LEAF01 %ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/49') == {})

# T: a port-channel that lost all members is a theme (with the members and why); a config change is not
from summarize import pc_outages
_t_lines = [
    '2025 Nov 14 12:17:55.372 LEAF-TEST-01 %ETHPORT-5-IF_DOWN_NONE: Interface port-channel229 is down (None)',
    '2025 Nov 14 12:17:55.376 LEAF-TEST-01 %ETH_PORT_CHANNEL-5-PORT_DOWN: port-channel229: Ethernet1/31 is down',
    '2025 Nov 14 12:17:55.428 LEAF-TEST-01 %ETHPORT-5-IF_DOWN_CFG_CHANGE: Interface Ethernet1/31 is down(Config change)',
    '2025 Nov 14 12:18:23.781 LEAF-TEST-01 %ETHPORT-5-IF_DOWN_PORT_CHANNEL_MEMBERS_DOWN: Interface port-channel229 is down (No operational members)',
    '2025 Nov 14 12:18:45.969 LEAF-TEST-01 %ETHPORT-5-IF_UP: Interface port-channel229 is up in mode trunk',
    '2025 Nov 14 13:00:42.658 LEAF-TEST-01 %ETH_PORT_CHANNEL-5-PORT_DOWN: port-channel10: Ethernet1/47 is down',
    '2025 Nov 14 13:00:42.717 LEAF-TEST-01 %ETHPORT-5-IF_DOWN_INITIALIZING: Interface Ethernet1/47 is down (Initializing)',
    '2025 Nov 14 13:00:47.873 LEAF-TEST-01 %ETH_PORT_CHANNEL-5-PORT_DOWN: port-channel10: Ethernet1/2 is down',
    '2025 Nov 14 13:00:47.952 LEAF-TEST-01 %ETHPORT-5-IF_DOWN_PORT_CHANNEL_MEMBERS_DOWN: Interface port-channel10 is down (No operational members)',
    '2025 Nov 14 13:00:48.163 LEAF-TEST-01 %ETHPORT-5-IF_DOWN_INITIALIZING: Interface Ethernet1/2 is down (Initializing)',
    '2025 Nov 14 13:00:51.046 LEAF-TEST-01 %ETHPORT-5-IF_UP: Interface port-channel10 is up in mode trunk',
]
_t_out = pc_outages(_t_lines)
T_ok = (len(_t_out) == 2 and _t_out[0]['config'] and not _t_out[1]['config']
        and _t_out[1]['port'] == 'port-channel10' and _t_out[1]['seconds'] == 4
        and _t_out[1]['members'] == ['Ethernet1/47 (Initializing)', 'Ethernet1/2 (Initializing)'])

# U: advisories sorted by the configuration (anonymized feature lines from real leaf/border-gateway configs)
from advisories import upgrade_report
_u_psirt = {'fetched': 'test', 'versions': {
    '9.3(9)': [{'id': i, 'sir': sir, 'first_fixed': ff} for i, sir, ff in [
        ('cisco-sa-napi-rce-r2shwu2j', 'Critical', ['10.3(10)']),
        ('cisco-sa-nxos-cdp-dos-ce-wWvPucC9', 'High', ['9.3(10)']),
        ('cisco-sa-nxos-bshacepe-bApeHSx7', 'Medium', ['9.3(14)']),
        ('cisco-sa-nxos-dhcp6-relay-dos-znEAA6xn', 'High', ['9.3(10)']),
        ('cisco-sa-nxos-nscpdos-SnderkC7', 'Medium', ['10.3(9)']),
        ('cisco-sa-nxos-mppe-dhKZAFgb', 'Medium', ['10.3(10)']),
        ('cisco-sa-nxos-ebgp-dos-L3QCwVJ', 'High', ['9.3(13)']),
        ('cisco-sa-future-unknown', 'Low', [])]],
    '9.3(16)': [{'id': 'cisco-sa-napi-rce-r2shwu2j'}, {'id': 'cisco-sa-nxos-nscpdos-SnderkC7'},
                {'id': 'cisco-sa-nxos-mppe-dhKZAFgb'}]}}
_u_cfg = """version 9.3(9) Bios:version 05.45
hostname LEAF-TEST-01
feature bash-shell
feature tacacs+
nv overlay evpn
feature bgp
feature dhcp
feature lldp
no password strength-check
no ipv6 dhcp relay
vlan 2824
  name vrf-l3fwd-2824
  vn-segment 3328204
vlan 2825
  vn-segment 332825
vrf context TEST-A
  vni 332824
vrf context TEST-B
  vni 332825
line vty
"""
_u = upgrade_report(_u_psirt, '', '9.3(16)', _u_cfg)
_u_st = {i['id'].split('-')[3] if i['id'].startswith('cisco-sa-nxos') else i['id']: i['status'] for i in _u['items']}
_u_none = upgrade_report(_u_psirt, '9.3(9)', '', '2026 Dec 12 09:41:07 LEAF01 %ETHPORT-5-IF_UP: Interface Ethernet1/1 is up')
# draft rules from advisory pages (synthetic HTML in the shape of a Cisco advisory)
from advisories import advisory_text, draft_rule, draft_rule_code
_d_html = ('<h2>Vulnerable Products</h2><p>Affects Nexus 9000 Series Switches in standalone NX-OS mode.</p>'
           '<h3>Determine the Status</h3><pre>switch# show feature | include nxapi<br>nxapi    1    enabled</pre>'
           '<h2>Products Confirmed Not Vulnerable</h2><pre>switch# show running-config | include bash</pre>')
_d1 = draft_rule(advisory_text(_d_html))
_d2 = draft_rule(advisory_text('<h2>Vulnerable Products</h2><p>affected Nexus 9000 switches regardless of '
                               'device configuration.</p><h2>Workarounds</h2>'))
_d3 = draft_rule(advisory_text('<h2>Vulnerable Products</h2><pre>switch# show running-config | include '
                               '&quot;ip dhcp relay&quot;</pre><h2>Workarounds</h2>'))
D_ok = (_d1[:2] == ('feature', 'nxapi') and _d1[2] == ['show feature | include nxapi']
        and draft_rule_code('cisco-sa-new-feat-AbCd1234', *_d1[:2]) == "    'cisco-sa-new-feat': _feature('nxapi', 'nxapi'),"
        and _d2[0] == 'always' and _d3[:2] == ('config', 'ip dhcp relay')
        # a prompt and its command in separate tags (real advisory pages), a hardware-only check, a protocol check
        and draft_rule(advisory_text('<h2>Vulnerable Products</h2><pre>switch# <b>show module</b></pre>'
                                     '<h2>Workarounds</h2>'))[:2] == ('platform', '')
        and draft_rule(advisory_text('<h2>Vulnerable Products</h2><pre><span>n9k#</span><br><span>show bgp sessions'
                                     '</span></pre><h2>Workarounds</h2>'))[:2] == ('feature', 'bgp'))
# advisories listed only for the target release (an upgrade to 10.6(1) brings new ones)
_n_psirt = {'fetched': 'test', 'versions': {'9.3(16)': [{'id': 'cisco-sa-nxos-nscpdos-SnderkC7', 'sir': 'Medium'}],
            '10.6(1)': [{'id': 'cisco-sa-n9k-s1-rce-EH8dEtr', 'sir': 'Critical', 'first_fixed': ['10.6(4)']},
                        {'id': 'cisco-sa-bgp-iefab-3hb2pwtx', 'sir': 'Medium'},
                        {'id': 'cisco-sa-nginx-nov-2026-e8jska2s', 'sir': 'High'}]}}
_n1 = upgrade_report(_n_psirt, '9.3(16)', '10.6(1)', _u_cfg)
_n2 = upgrade_report(_n_psirt, '9.3(16)', '10.6(1)', _u_cfg, 'N9K-C93180YC-FX')
_n_st = lambda r: {i['id'].split('-')[2]: i['status'] for i in r['new_in_target']}
N2_ok = (_n_st(_n1) == {'n9k': 'check', 'nginx': 'upgrade_only', 'bgp': 'applies'}
         and _n_st(_n2) == {'nginx': 'upgrade_only', 'bgp': 'applies'}
         and _n1['new_in_target'][0]['sir'] == 'Critical'
         and upgrade_report(_n_psirt, '9.3(16)', '', _u_cfg)['new_in_target'] == [])
U_ok = D_ok and N2_ok and (_u['version'] == '9.3(9)' and _u['config_seen']
        and _u_st == {'cisco-sa-napi-rce-r2shwu2j': 'not_applicable', 'cdp': 'applies', 'bshacepe': 'applies',
                      'dhcp6': 'not_applicable', 'nscpdos': 'upgrade_only', 'mppe': 'check', 'ebgp': 'not_applicable',
                      'cisco-sa-future-unknown': 'check'}
        and _u['remaining_after_target'] == ['cisco-sa-nxos-nscpdos-SnderkC7', 'cisco-sa-nxos-mppe-dhKZAFgb']
        and len(_u['hygiene']) == 5 and 'VLAN 2824' in _u['hygiene'][2] and 'TEST-B' not in ' '.join(_u['hygiene'])
        and not _u_none['config_seen']
        and {i['status'] for i in _u_none['items'] if 'cdp' in i['id'] or 'bshacepe' in i['id']} == {'check'})

# V: a running-config pasted into the log page is recognised (not matched line by line); logs are not
from summarize import is_running_config
_v_cfg = (['LEAF-TEST-01# show run', '', '!Command: show running-config', 'version 9.3(9) Bios:version 05.45',
           'hostname LEAF-TEST-01', 'feature bgp', 'feature lldp'] +
          sum([[f'interface Ethernet1/{i}', '  description * TEST *', '  mtu 9216', '  no shutdown'] for i in range(1, 12)], []))
_v_log = ['2026 Dec 12 09:41:07 LEAF-TEST-01 %ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/49 is down (Link failure)'] * 30 + \
         ['Device-ID          Local Intrfce  Hldtme Capability  Platform      Port ID',
          'ACCESS-TEST-01     Eth1/2         150    S I s       C9300L-48T-4X Gig1/1/1']
V_ok = (is_running_config(_v_cfg) and not is_running_config(_v_cfg[2:5] + _v_log)
        and not is_running_config(_v_log) and not is_running_config([]))

# W: hardening and consistency checks on a configuration (Cisco Guide to Securing NX-OS Software Devices)
from advisories import config_facts as _cf, hygiene as _hy
_w_bad = """version 9.3(9)
hostname LEAF-TEST-01
feature tacacs+
feature bgp
tacacs-server host 192.0.2.10 key 7 XXXX
aaa group server tacacs+ TAC
    server 192.0.2.10
aaa authentication login default group TAC none
ssh key rsa 1024
snmp-server community public group network-operator
snmp-server user mon network-operator auth XXXX
ntp server 192.0.2.20 use-vrf management
vlan 10
  vn-segment 10010
interface nve1
  member vni 10010
  member vni 10099
interface Vlan10
  no shutdown
  ip address 10.0.0.1/24
interface Ethernet1/1
  no ip redirects
  ip address 10.1.1.1/31
interface mgmt0
  ip address 192.0.2.5/24
line vty
  access-class SSH-IN in
"""
_w_good = """version 9.3(9)
hostname LEAF-TEST-02
feature tacacs+
aaa group server tacacs+ TAC
    server 192.0.2.10
aaa authentication login default group TAC local
aaa accounting default group TAC
ssh key rsa 2048
snmp-server community ro-mon group network-operator
snmp-server community ro-mon use-ipv4acl SNMP-IN
snmp-server globalEnforcePriv
ntp server 192.0.2.20 key 1 use-vrf management
ntp authenticate
logging server 192.0.2.30 6 use-vrf management
copp profile strict
interface Vlan10
  no ip redirects
  ip address 10.0.0.1/24
line vty
  access-class SSH-IN in
"""
_w1, _w2 = _hy(_cf(_w_bad)), _hy(_cf(_w_good))
_w_has = lambda key: any(key in x for x in _w1)
W_ok = (all(_w_has(k) for k in ["community public", "globalEnforcePriv", "ntp authenticate", "No 'logging server'",
                                 "aaa accounting default", "none': if the AAA", "No CoPP profile", "rsa 1024",
                                 "1 L3 interface(s): Vlan10", "10099"])
        and not any('mgmt0' in x or 'Ethernet1/1' in x for x in _w1)
        and _w2 == []
        # the same findings when the file was saved on Windows (CRLF line ends)
        and _hy(_cf(_w_bad.replace('\n', '\r\n'))) == _w1)

# X: a session paste with internal event-history (not log messages) and an EVPN MAC-move incident
from summarize import split_event_history, mac_moves, mac_move_theme, apply_curated, summarize as _summ
_x_raw = """LEAF-TEST-01# show logging logfile | include "Jan 16 14:5"
2026 Jan 16 14:50:20.100 LEAF-TEST-01 %ETH_PORT_CHANNEL-5-PORT_DOWN: port-channel1: Ethernet1/10 is down
2026 Jan 16 14:51:20.100 LEAF-TEST-01 %L2FM-2-L2FM_MAC_FLAP_DISABLE_LEARN: Disabling learning in vlan 2000 for 120s due to too many mac moves
2026 Jan 16 14:51:29.916 LEAF-TEST-01 hmm: (TEST-VRF) [IPv4] Detected a potential duplicate host 192.0.2.34/32
2026 Jan 16 14:51:38.472 LEAF-TEST-01 %L2RIB-2-L2RIB_DUPLICATE_HOST_DURING_LOCAL_UPDATE_VNI: Detected duplicate host MAC 0050.56aa.0001 in topology: 2000 du
ring local update
2026 Jan 16 14:51:40.000 LEAF-TEST-01 %L2RIB-2-L2RIB_DUPLICATE_HOST_DURING_REMOTE_UPDATE: Detected duplicate host MAC 0050.56aa.0002 in topology: 2001 during remote update
2026 Jan 16 14:51:41.000 LEAF-TEST-01 %L2RIB-2-L2RIB_UNFREEZE_LIMIT_HIT_MAC_PERMANENTLY_FROZEN: Unfreeze limit (3) hit, MAC 0050.56aa.0001 in topology: 2000 is permanently frozen
2026 Jan 16 14:52:03.000 LEAF-TEST-01 %OSPF-5-ADJCHANGE: ospf-1 [1234] Nbr 192.0.2.1 on Vlan10 went DOWN
LEAF-TEST-01# show system internal l2fm event-history msgs

2026 Jan 30 14:21:16.212236: E_MTS_RX    [RSP] Opc:MTS_OPC_L2FMC_CFG_DNLD_MAC_CFG(21549), Id:0X0151672D, Ret:SUCCESS
    Src:0x00000102/376, Dst:0x00000101/1467, Flags:None
    Payload:
    0x0000:  00 00 00 00 00 00 00 00 00 00 00 00

2026 Jan 30 14:21:16.210501: E_MTS_TX    [REQ] Opc:MTS_OPC_L2FMC_CFG_DNLD_MAC_CFG(21549), Id:0X6E0E128D, Ret:SUCCESS

2026 Jan 30 14:22:03.364345: E_DEBUG    l2fm [24163]: l2fm_macdb_insert(9307): unexpected! entry 0050.56aa.0003 already exists in SW. skip HW install
LEAF-TEST-01#"""
_x_recs, _x_note = split_event_history(split_records(_x_raw, limit=5000))
_x_coded = sum(1 for r in _x_recs if '%' in r) >= 3
_x_m = [classify_nocode(r, force=_x_coded) or apply_curated(r, adjust_unknown_code(r, m.match(r))) for r in _x_recs]
_x_sum = _summ(_x_recs, _x_m)
_x_th = mac_move_theme(mac_moves(_x_recs))['advice']
X_ok = (len(_x_recs) == 7 and _x_note and _x_note.startswith('3 internal event-history entries from l2fm')
        and not any('E_MTS' in r or 'E_DEBUG' in r for r in _x_recs)
        and _x_sum['headline'] == 'MAC moves / duplicate hosts'
        and 'Routing adjacencies' in [t['theme'] for t in _x_sum['themes']]
        and [t for t in _x_sum['themes'] if t['theme'] == 'Routing adjacencies'][0]['events'] == 1
        and 'vlan' not in _x_th and '1 VLAN(s) (2000)' in _x_th and '2 duplicate host MAC(s)' in _x_th
        and '1 possible duplicate host IP(s) in 1 VRF(s) (TEST-VRF)' in _x_th
        and 'permanently frozen: 0050.56aa.0001 in topology 2000' in _x_th and 'VMware' in _x_th
        and all(x['results'][0]['source'] == 'curated' for x in _x_m[2:6])
        and _x_sum['needs_review'] == 0)

# Y: a switch boot in the log (vPC peer that reloaded) and unsupported transceivers
_y_raw = """LEAF-TEST-02# show logging logfile | include "Jan 16 14:5"
2026 Jan 16 14:55:23.439 LEAF-TEST-02 %PLATFORM-5-PS_FOUND: Power supply 1 found (Serial number TEST0001)
2026 Jan 16 14:55:23.439 LEAF-TEST-02 %PLATFORM-2-PS_OK: Power supply 1 ok (Serial number TEST0001)
2026 Jan 16 14:55:23.470 LEAF-TEST-02 %PLATFORM-5-FAN_DETECT: Fan module 1 (Serial number ) Fan1(sys_fan1) detected
2026 Jan 16 14:55:25.411 LEAF-TEST-02 %VDC_MGR-5-VDC_STATE_CHANGE: vdc 1 state changed to create pending
2026 Jan 16 14:55:26.014 LEAF-TEST-02  %DAEMON-2-SYSTEM_MSG: <<%ASCII-CFG-2-CONF_CONTROL>> Binary restore - ascii-cfg[19288]
2026 Jan 16 14:55:53.256 LEAF-TEST-02 %USER-0-SYSTEM_MSG: end of default policer - copp
2026 Jan 16 14:55:58.122 LEAF-TEST-02 %MODULE-5-ACTIVE_SUP_OK: Supervisor 1 is active (Serial number: TEST0002)
2026 Jan 16 14:56:05.072 LEAF-TEST-02 %ETH_PORT_CHANNEL-5-CREATED: port-channel1 created
2026 Jan 16 14:56:05.717 LEAF-TEST-02 %VDC_MGR-2-VDC_ONLINE: vdc 1 has come online
2026 Jan 16 14:56:05.971 LEAF-TEST-02 %ETHPORT-5-IF_DOWN_PORT_CHANNEL_MEMBERS_DOWN: Interface port-channel1 is down (No operational members)
2026 Jan 16 14:57:59.345 LEAF-TEST-02 %ASCII-CFG-2-CONF_CONTROL: System ready
2026 Jan 16 14:58:12.295 LEAF-TEST-02 %ETHPORT-3-IF_UNSUPPORTED_TRANSCEIVER: Transceiver on interface Ethernet1/2 is not supported
2026 Jan 16 14:58:12.297 LEAF-TEST-02 %ETHPORT-5-IF_DOWN_ADMIN_DOWN: Interface Ethernet1/2 is down (Administratively down)
2026 Jan 16 14:58:12.412 LEAF-TEST-02 %ETHPORT-3-IF_UNSUPPORTED_TRANSCEIVER: Transceiver on interface Ethernet1/3 is not supported
2026 Jan 16 14:58:12.415 LEAF-TEST-02 %ETHPORT-5-IF_DOWN_ADMIN_DOWN: Interface Ethernet1/3 is down (Administratively down)
2026 Jan 16 14:58:18.642 LEAF-TEST-02 %ETHPORT-3-IF_UNSUPPORTED_TRANSCEIVER: Transceiver on interface Ethernet1/25 is not supported
2026 Jan 16 14:58:18.645 LEAF-TEST-02 %ETHPORT-5-IF_DOWN_NONE: Interface Ethernet1/25 is down (None)
2026 Jan 16 14:59:08.771 LEAF-TEST-02 %ETHPORT-5-IF_UP: Interface port-channel1 is up in mode trunk
2026 Jan 16 14:59:22.493 LEAF-TEST-02 %OSPF-5-ADJCHANGE:  ospf-UNDERLAY [24613]  Nbr 192.0.2.48 on Vlan3600 went FULL
2026 Jan 16 14:55:57.971 LEAF-TEST-02 %CARDCLIENT-2-FPGA_BOOT_PRIMARY: IOFPGA booted from Primary
2026 Jan 16 14:55:58.136 LEAF-TEST-02 %IM-5-IM_INTF_STATE: mgmt0 is DOWN in vdc 1
2026 Jan 16 14:56:38.333 LEAF-TEST-02 %NVE-5-NVE_INTF_STATE:    nve1: NVE Interface state changed to up
2026 Jan 16 14:58:24.834 LEAF-TEST-02 %VMAN-2-GUESTSHELL_ENABLED: The guest shell has been enabled.
LEAF-TEST-02#"""
_y_recs = split_records(_y_raw, limit=5000)
_y_m = [classify_sysmsg(r) or classify_nocode(r, force=True) or apply_curated(r, adjust_unknown_code(r, m.match(r))) for r in _y_recs]
_y_sum = _summ(_y_recs, _y_m)
_y_names = [t['theme'] for t in _y_sum['themes']]
_y_rel = _y_sum['themes'][0]['advice'] if _y_sum['themes'] else ''
_y_ut = [t for t in _y_sum['themes'] if t['theme'] == 'Unsupported transceivers']
_sev_sorted = lambda summ: [t['worst_severity'] for t in summ['themes']] == sorted(t['worst_severity'] for t in summ['themes'])
Y_ok = (_y_sum['headline'] == 'Switch reload'
        and _sev_sorted(_y_sum) and _sev_sorted(_x_sum)      # themes: most severe first
        and 'boot from Jan 16 14:55:23' in _y_rel and "'System ready' 14:57:59" in _y_rel and 'Po1 14:59:08' in _y_rel
        and 'show system reset-reason' in _y_rel and 'show logging nvram' in _y_rel and 'port-channel1' in _y_rel
        and not any(n.startswith('Port-channel') or n.startswith('Power') or n.startswith('Routing') for n in _y_names)
        and bool(_y_ut) and 'Eth1/2-3, Eth1/25' in _y_ut[0]['advice'] and 'Not shut down: Eth1/25.' in _y_ut[0]['advice']
        and [a['code'] for a in _y_sum['actions']] == ['ETHPORT-3-IF_UNSUPPORTED_TRANSCEIVER']
        and all(g.get('boot') for g in _y_sum['groups'])
        and _y_sum['needs_review'] == 0
        and {g['code'] for g in _y_sum['groups'] if g['source'] == 'curated'} >= {
            'CARDCLIENT-2-FPGA_BOOT_PRIMARY (FPGA_BOOT)', 'IM-5-IM_INTF_STATE (IF_STATE)',
            'NVE-5-NVE_INTF_STATE (NVE_STATE)', 'VMAN-2-GUESTSHELL_ENABLED (GUESTSHELL)'})

# Z: Cisco guides index (optional, private): the right release train and the right section come first
import os as _os
Z_ok = None
if _os.path.exists('data/docs_index.json.gz'):
    from docs import DocsIndex, release_for
    _z = DocsIndex('data/docs_index.json.gz')
    _q = 'MAC moves duplicate hosts permanently frozen MAC l2rib duplicate host topology clear'
    _z106 = _z.search(_q, '10.6(4)')
    _z93 = _z.search(_q, '9.3(9)')
    _zvpc = _z.search('vpc peer-link failure keepalive secondary disables vpc ports', '9.3(9)')
    Z_ok = (release_for('9.3(16)') == '93x' and release_for('10.2(5)') == '102x' and release_for('10.6(4)') == '106x'
            and release_for('') == '93x'
            and any('permanent freeze' in d['section'] for d in _z106)
            and all('10.6' in d['book'] for d in _z106) and all('9.3' in d['book'] for d in _z93)
            and any(d['guide'] == 'VXLAN' for d in _z93)
            and any(d['guide'] == 'Interfaces' for d in _zvpc)
            and all(len(d['snippet']) <= 250 and d['url'].startswith('https://www.cisco.com/')
                    for d in _z106 + _z93 + _zvpc)
            and sum(bool(d['snippet']) for d in _z106 + _z93 + _zvpc) >= 3
            # snippets are explanation, never CLI examples or syslog output
            and not any(re.search(r'\b[A-Z][A-Z0-9_]+-\d-[A-Z0-9_]+|#|\d{2}:\d{2}:\d{2}|Example', d['snippet'])
                        for d in _z106 + _z93 + _zvpc))

report = {
    'catalog_entries': len(cat),
    'A_exact_code_top1': round(A, 3),
    'B_no_code_top1': round(B1, 3), 'B_no_code_top3': round(B3, 3),
    'B_no_code_top1_informative_text(>=4 words)': round(B1i, 3), 'B_informative_share': round(len(informative) / len(sample), 3),
    'C_changed_in_10.4_n': len(changed), 'C_unknown_code_top1': round(C1, 3),
    'D_conf_median_known': round(float(np.median(conf_known)), 3),
    'D_conf_median_held_out': round(float(np.median(conf_new)), 3),
    'E_wrapped_lines_rejoined': bool(E_ok),
    'F_cli_prompt_skipped': bool(F_ok),
    'H_mcelog_variants_curated': bool(H_ok),
    'I_kernel_edac_folded_curated': bool(I_ok),
    'J_glued_records_split': bool(J_ok),
    'K_boot_log_ok_inner_mce': bool(K_ok),
    'L_kernel_boot_lines_by_level': bool(L_ok),
    'M_repeats_nocode_flapping': bool(M_ok),
    'N_obfl_panic_reason_sections': bool(N_ok),
    'O_sysmsg_and_unknown_code_kept': bool(O_ok),
    'P_psirt_by_version': bool(P_ok),
    'Q_stp_dispute_storm': bool(Q_ok),
    'R_ios_log_recognised': bool(R_ok),
    'S_neighbors_from_cdp': bool(S_ok),
    'T_port_channel_outage': bool(T_ok),
    'U_advisories_by_config': bool(U_ok),
    'V_config_not_log': bool(V_ok),
    'W_hardening_checks': bool(W_ok),
    'X_event_history_mac_moves': bool(X_ok),
    'Y_reload_unsupported_optics': bool(Y_ok),
    'Z_docs_index': Z_ok,
}
print(json.dumps(report, indent=1))
json.dump(report, open('data/eval_report.json', 'w'), indent=1)
