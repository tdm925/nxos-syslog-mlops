"""Turns a pasted log fragment into records, enriches generic messages and builds a summary.

Everything here is rule-based (no ML). Texts written by us, not taken from Cisco documentation,
carry source "curated" so the page can show them differently.
"""
import re
import collections
from datetime import datetime, timezone, timedelta

# A new record starts with a timestamp ("2026 Apr  5 18:47:32.420", "Apr  5 18:47:32"), with %CODE,
# or is a Linux kernel line "<7>[58873454.159445] ..." (OBFL stack traces, dmesg).
RECORD_START = re.compile(r'^(\d{4}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}'
                          r'|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|%[A-Z]|(?:<\d>)?\[\s*\d+\.\d+\]'
                          r'|[.*]?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{4}\s+\d{2}:\d{2}:\d{2})')   # IOS-XE: "Nov  8 2025 09:31:37"
IOS_TS_RE = re.compile(r'^[.*]?([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{4})\s+(\d{2}:\d{2}:\d{2})')
# CLI prompt with a command, e.g. "LEAF01# show logging logfile | i mcelog" or "sw(config)> ...".
# NX-OS prompts end with '#'. A bare prompt, a config-mode prompt with anything after it, or an exec prompt
# with a usual command. Narrow on purpose: a wrapped message tail like "748> test" or "Port# 3" is not a prompt.
PROMPT_RE = re.compile(r'^[A-Za-z][A-Za-z0-9_.\-]*(?:\([^)]*\)#.*|#\s*$|#\s*(?:sh|show|dir|copy|run|ping|'
                       r'traceroute|clear|attach|terminal|term|conf|configure|exit|end|bash|install|reload|debug|'
                       r'undebug|tac-pac|where|echo)\b.*)$', re.I)
SEPARATOR_RE = re.compile(r'^[-=*]{10,}$')
PANIC_PART_RE = re.compile(r'^Panic#\d+\s+Part\d+$', re.I)
GLUED_RE = re.compile(r'(?<=\S)(?=\d{4}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+\S+\s+%[A-Z])')
TS_RE = re.compile(r'^(?:(\d{4})\s+)?([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+(\S+)?')


def split_records(text: str, limit: int = 200):
    """Split pasted text into log records.

    Terminal/CLI copies wrap long lines at a fixed width, often in the middle of a word
    ("mcel" + "og"), so a continuation line is glued to the previous record as is.
    If no line looks like a log record (free-text questions), every line stays separate.
    """
    # records glued together without a line break (log forwarded by e-mail or chat):
    # "... - mcelog2024 Jan 21 00:03:17.068 HOST %DAEMON-3-..." -> break before the full timestamp + host + %CODE
    text = GLUED_RE.sub('\n', text)
    lines = [l.rstrip('\r') for l in text.split('\n')]
    if not any(RECORD_START.match(l.lstrip()) for l in lines):
        return [l.strip() for l in lines if l.strip()][:limit]
    records = []
    skipping = True  # text before the first record (a CLI prompt, a header) is not log
    for l in lines:
        if PANIC_PART_RE.match(l.strip()):
            continue          # "Panic#1 Part6": a separator inside an OBFL stack trace, not log text
        if not l.strip() or SEPARATOR_RE.match(l.strip()):
            skipping = True   # a blank line or a ----/==== rule ends the record (other OBFL sections follow)
            continue
        if RECORD_START.match(l.lstrip()):
            records.append(l.lstrip())
            skipping = False
        elif PROMPT_RE.match(l.lstrip()):
            skipping = True   # the command and its wrapped tail are dropped
        elif not skipping:
            records[-1] += l  # keep spaces: the wrap may fall right before or after one
    return collapse_kernel_mce([r.strip() for r in records])[:limit]


# --- Linux kernel EDAC machine-check lines ------------------------------------------------------
# One machine-check event is printed as several kernel lines:
#   HANDLING MCE MEMORY ERROR / CPU n: Machine Check Event: 0 Bank b: <status> / TSC / ADDR .. MISC .. / PROCESSOR ..
# They are folded into one record per event, with the status decoded (Intel SDM Vol. 3B, chapter 15).
EDAC_RE = re.compile(r'^(<\d>\[\s*[\d.]+\])\s*EDAC (\S+) (MC\d+):\s*(.*)$')
MMM = {0: 'generic', 1: 'memory read', 2: 'memory write', 3: 'address/command', 4: 'memory scrubbing'}


def decode_mci_status(status: int):
    """Architectural fields of IA32_MCi_STATUS."""
    mcacod = status & 0xffff
    d = {'corrected': not (status >> 61) & 1, 'overflow': bool((status >> 62) & 1),
         'pcc': bool((status >> 57) & 1), 'mcacod': mcacod}
    if mcacod & 0xff80 == 0x80:          # 0000 0000 1MMM CCCC: memory controller error
        d['type'] = MMM.get((mcacod >> 4) & 7, 'reserved')
        ch = mcacod & 0xf
        d['channel'] = None if ch == 0xf else ch
    return d


MCE_LINE_RE = re.compile(r'^((?:<\d>)?\[\s*[\d.]+\])\s*mce: \[Hardware Error\]:\s*(.*Machine Check.*)$', re.I)


def describe_mce(lines, driver, mc, prefix, label=None):
    t = ' '.join(lines)
    st = re.search(r'CPU (\d+): Machine Check (?:Event|Exception): \S+ Bank (\d+): ([0-9a-f]+)', t, re.I)
    addr = re.search(r'ADDR ([0-9a-f]+)', t, re.I)
    sock = re.search(r'SOCKET (\d+)', t)
    when = re.search(r'TIME (\d{9,})', t)
    parts = []
    if st:
        d = decode_mci_status(int(st.group(3), 16))
        kind = 'corrected' if d['corrected'] else 'UNCORRECTED'
        parts.append(f"{kind} {d.get('type', 'machine check')} error" +
                     (f", channel {d['channel']}" if d.get('channel') is not None else '') +
                     (', overflow' if d['overflow'] else '') + (', processor context corrupt' if d['pcc'] else ''))
        parts.append(f'CPU {st.group(1)} bank {st.group(2)} status {st.group(3)}')
    else:
        parts.append('details only, the start of the event is cut off')
    if sock:
        parts.append(f'socket {sock.group(1)}')
    if addr:
        parts.append(f'addr 0x{addr.group(1)}')
    if when:
        parts.append('time ' + datetime.fromtimestamp(int(when.group(1)), timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'))
    head = label or f'EDAC {driver} {mc}: MCE memory error:'
    return f'{prefix} {head} ' + ', '.join(parts)


def collapse_kernel_mce(records):
    out, group, meta = [], [], None

    def flush():
        if group:
            out.append(describe_mce(group, *meta))
    for r in records:
        m = EDAC_RE.match(r)
        if not m:
            flush(); group, meta = [], None
            k = MCE_LINE_RE.match(r)       # "[61.89] mce: [Hardware Error]: CPU 0: Machine Check Exception: 0 Bank 7: ..."
            out.append(describe_mce([k.group(2)], '', '', k.group(1), label='mce: machine check:') if k else r)
            continue
        prefix, driver, mc, body = m.groups()
        if body.upper().startswith('HANDLING MCE') or meta is None or meta[1] != mc:
            flush(); group, meta = [], (driver, mc, prefix)
        group.append(body)
    flush()
    return out


KERNEL_TIME_RE = re.compile(r'\btime (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) UTC')


# NX-OS version from the pasted text: "NXOS: version 9.3(16)" (show version) or the boot image name in the
# kernel command line / boot log: "nxos.9.3.9.bin", "nxos64-cs.10.2.5.M.bin"
SHOWVER_RE = re.compile(r'(?:NXOS|system|NX-OS)[:\s]+version\s+(\d+\.\d+\(\d+[a-z]?\))', re.I)
IMAGE_RE = re.compile(r'nxos(?:64)?(?:-cs)?\.(\d+)\.(\d+)\.(\d+[a-z]?)(?:\.[A-Z])?\.bin', re.I)


def version_from_text(text: str):
    m = SHOWVER_RE.search(text or '')
    if m:
        return m.group(1)
    m = IMAGE_RE.search((text or '').replace('\n', ''))   # the image name may be wrapped across lines
    return f'{m.group(1)}.{m.group(2)}({m.group(3)})' if m else ''


# --- facts from the other sections of 'show logging onboard' -------------------------------------------------------
OBFL_TS = r'([A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2} \d{4})'
PANIC_REASON_RE = re.compile(r'\[\s*([\d.]+)\][^\n]*Kernel panic - not syncing: ([^\n]+)')
STACK_AT_RE = re.compile(r'STACK TRACE GENERATED AT\s+([^\n]+)')
WDT_RE = re.compile(r'WDT last punched at (\d+)')
UPTIME_REC_RE = re.compile(OBFL_TS + r':\s+Card Uptime Record\s*\n-+\s*\nUptime: (\d+)[^\n]*\nReset Reason: ([^\n]+)')
EXC_RE = re.compile(r'System Errorcode\s*:\s*0x[0-9a-fA-F]+ ([A-Z0-9_]+): ([^\n]+)[\s\S]{0,600}?\nTime\s*:\s*([^\n]+)')
BOOT_ROW_RE = re.compile(r'^\s*\d+\s+(N9K-\S+)\s+\d+\s+(\d\d/\d\d/\d\d \d\d:\d\d:\d\d)\s.*?(\d+\.\d+\(\d+[a-z]?\))\s*$', re.M)


UPTIME_SUM_RE = re.compile(r'First power on\s*:\s*([^\n]+)\nTotal uptime\s*:\s*([^\n]+)\n'
                           r'Total downtime\s*:\s*([^\n]+)\nNumber of resets\s*:\s*(\d+)')


def obfl_facts(text: str):
    """Short findings from OBFL sections that are not log lines: panic reason, reset reasons, exceptions, boots."""
    facts = {}
    p = PANIC_REASON_RE.search(text or '')
    if p:
        at = STACK_AT_RE.search(text)
        panic = {'reason': p.group(2).strip(), 'at': at.group(1).strip() if at else None}
        w = WDT_RE.search(text)
        if w and 'WATCHDOG' in panic['reason'].upper():
            panic['wdt_gap_s'] = round(float(p.group(1)) - int(w.group(1)) / 1e9, 1)   # punched at: nanoseconds
        facts['panic'] = panic
    resets = [{'at': t, 'uptime_s': int(u), 'reason': r.strip()} for t, u, r in UPTIME_REC_RE.findall(text or '')]
    known = [r for r in resets if not r['reason'].lower().startswith('unknown')]
    if resets:
        facts['resets'] = {'records': len(resets), 'unknown': len(resets) - len(known),
                           'known': collections.Counter(r['reason'] for r in known).most_common()}
    exc = [{'code': c, 'text': t.strip(), 'at': a.strip()} for c, t, a in EXC_RE.findall(text or '')]
    if exc:
        facts['exceptions'] = exc[:10]
    up = UPTIME_SUM_RE.search(text or '')
    if up:
        facts['uptime_summary'] = {'first_power_on': up.group(1).strip(), 'total_uptime': up.group(2).strip(),
                                   'total_downtime': up.group(3).strip(), 'resets': int(up.group(4))}
    boots = BOOT_ROW_RE.findall(text or '')
    if boots:
        facts['boots'] = {'count': len(boots), 'card': boots[0][0], 'first': boots[0][1], 'last': boots[-1][1],
                          'versions': list(dict.fromkeys(v for _, _, v in boots)), 'last_version': boots[-1][2]}
    return facts


def obfl_notes(f: dict):
    notes = []
    if f.get('panic'):
        p = f['panic']
        msg = f"Kernel panic reason: \"{p['reason']}\"" + (f" (stack trace generated {p['at']})" if p.get('at') else '') + '.'
        r = p['reason'].upper()
        if 'WATCHDOG' in r:
            msg += (' The hardware (FPGA) watchdog was not refreshed' +
                    (f" for {p['wdt_gap_s']} s" if p.get('wdt_gap_s') else '') +
                    ': the software stopped responding (a hang), and the watchdog reset the switch. '
                    'Cisco TAC note 221551: check known bugs for this NX-OS release (see the bugs below); if it '
                    "recurs, collect 'show logging onboard kernel-trace', 'stack-trace' and 'exception-log', "
                    "'show system reset-reason', 'show processes log details' and logflash:log/messages, "
                    'and open a service request.')
        elif 'PCIE' in r or 'PARITY' in r or 'L2CACHE' in r or 'CACHE ERROR' in r:
            msg += (' Cisco TAC note 221551: a parity or fatal PCIe error makes the switch reload to avoid '
                    'processing bad data. Watch for 48 hours: a single event is transient; if it repeats, the '
                    'hardware is faulty and should be replaced.')
        else:
            msg += (" Collect 'show logging onboard stack-trace', 'kernel-trace' and 'exception-log' and "
                    "'show system reset-reason', check known bugs for this release, and open a service request.")
        notes.append(msg)
    if f.get('resets'):
        r = f['resets']
        known = ', '.join(f'{reason} ×{n}' for reason, n in r['known']) or 'none'
        msg = f"Card uptime records: {r['records']}; known reset reasons: {known}; {r['unknown']} with reason Unknown (0)."
        reasons = ' '.join(x for x, _ in r['known']).lower()
        if 'reload' in reasons or 'upgrade' in reasons:
            msg += ' A reload by CLI or upgrade is expected; the accounting log shows who ran it.'
        if 'fatal module error' in reasons:
            msg += " Fatal Module Error is a process crash (HA policy reset): run 'show cores' and open a case."
        if 'powercycled' in reasons.replace(' ', ''):
            msg += ' Module PowerCycled: check PSU cords, the inlet circuit and PDU alarms.'
        notes.append(msg)
    for e in f.get('exceptions', []):
        notes.append(f"OBFL exception {e['code']} at {e['at']}: {e['text']}")
    if f.get('boots'):
        b = f['boots']
        notes.append(f"Boot history: {b['count']} boots of {b['card']} from {b['first']} to {b['last']}; "
                     f"software {' → '.join(b['versions'])}.")
    if f.get('uptime_summary'):
        u = f['uptime_summary']
        msg = (f"OBFL uptime summary: first power on {u['first_power_on']}, total uptime {u['total_uptime']}, "
               f"total downtime {u['total_downtime']}, {u['resets']} reset(s).")
        records = max((f.get('boots') or {}).get('count', 0) - 1, (f.get('resets') or {}).get('records', 0) - 1)
        if records > u['resets']:
            msg += (f" These totals do not match the detailed records in the same output "
                    f"({(f.get('boots') or {}).get('count', '?')} boots, "
                    f"{(f.get('resets') or {}).get('records', '?')} card uptime records); rely on the detailed records.")
        notes.append(msg)
    return notes


def record_meta(record: str):
    i = IOS_TS_RE.match(record)
    if i:
        mon, day, year, hms = i.groups()
        try:
            return datetime.strptime(f'{year} {mon} {day} {hms}', '%Y %b %d %H:%M:%S'), None
        except ValueError:
            return None, None
    m = TS_RE.match(record)
    if not m:
        k = KERNEL_TIME_RE.search(record)    # folded kernel MCE event: wall time decoded from TIME <epoch>
        return (datetime.strptime(k.group(1), '%Y-%m-%d %H:%M:%S') if k else None), None
    year, mon, day, hms, host = m.groups()
    try:
        ts = datetime.strptime(f"{year or 1900} {mon} {day} {hms}", "%Y %b %d %H:%M:%S")
    except ValueError:
        ts = None
    host = host if host and not host.startswith('%') else None
    return ts, host


# --- generic wrappers that the Cisco reference does not document -------------------------------
# DAEMON-x-SYSTEM_MSG / KERN-x-SYSTEM_MSG carry messages of Linux daemons; the text decides meaning.
CURATED = [
    # --- messages a Nexus 9000 prints (mostly at boot) that are not in the System Messages References used here ---
    {
        'id': 'FPGA_BOOT',
        'pattern': re.compile(r'%CARDCLIENT-\d-(?:FPGA|MOD)_BOOT_\w+:.*booted from (\w+)', re.I),
        'explanation': 'Start-up report of the card: which flash image an FPGA (IOFPGA, MIFPGA) or the BIOS was loaded '
                       'from. "Primary" is the normal case.',
        'action': 'No action when it says Primary. If it says Golden (the backup image), the primary image was not used: '
                  "keep 'show version' and 'show module' and ask Cisco TAC.",
    },
    {
        'id': 'GUESTSHELL',
        'pattern': re.compile(r'%VMAN-\d-(?:ACTIVATION_STATE|GUESTSHELL_ENABLED|VIRT_INST_NOTICE|'
                              r'PACKAGE_SIGNING_LEVEL_ON_INSTALL):', re.I),
        'explanation': 'Virtual service manager (VMAN): the guest shell container (a Linux environment on the switch) '
                       'was checked, activated or started. Normal at boot when guestshell is enabled.',
        'action': 'No action is required unless the message reports a failure to activate.',
    },
    {
        'id': 'IF_STATE',
        'pattern': re.compile(r'%IM-\d-IM_INTF_STATE: (\S+) is (UP|DOWN)', re.I),
        'explanation': 'Interface manager: the state of an interface changed (here usually mgmt0, the management port). '
                       'At boot mgmt0 is reported DOWN first and UP when the link comes up.',
        'action': 'If mgmt0 stays DOWN, check its cable and the management switch port; TACACS+/RADIUS and syslog over '
                  'the management VRF do not work until it is UP.',
    },
    {
        'id': 'NVE_STATE',
        'pattern': re.compile(r'%NVE-\d-NVE_INTF_STATE:.*NVE Interface state changed to (\w+)', re.I),
        'explanation': 'The VXLAN tunnel interface (nve) changed state. "up" at boot is normal; "down" stops VXLAN '
                       'traffic to and from this VTEP.',
        'action': "If it went down: 'show nve interface nve1 detail' (source-interface loopback state), 'show nve peers'.",
    },
    {
        'id': 'EVPN_DUP_HOST',
        'pattern': re.compile(r'L2RIB_DUPLICATE_HOST_DURING_(?:LOCAL|REMOTE)_UPDATE'),
        'explanation': 'VXLAN EVPN duplicate host detection: the same MAC was learned again and again in different '
                       'places (local port and a remote VTEP, or two local ports) within a short time. L2RIB freezes '
                       'such a MAC for a while so that the moves stop flooding BGP EVPN updates.',
        'action': "Find where the MAC is learned ('show mac address-table address <mac>', 'show l2route evpn mac all') "
                  'and why it moves: a loop, two active links to one host, or a VM/host moving back and forth.',
    },
    {
        'id': 'HMM_DUP_IP',
        'display': 'hmm (duplicate host IP)',     # the line has no message code: name it after the process
        'pattern': re.compile(r'\bhmm: \(\S+\) \[IPv[46]\] Detected a potential duplicate host'),
        'severity': lambda r: 3,
        'explanation': 'Host mobility manager (HMM) of the VXLAN EVPN fabric saw the same host IP address move '
                       'between places too often and marked it as a possible duplicate. Repeated detections freeze '
                       'the entry.',
        'action': "Check 'show fabric forwarding ip local-host-db vrf <vrf>' (flag D = duplicate, DF = duplicate and "
                  'frozen) and find the two hosts or the loop behind the address. A permanently frozen IP is cleared with '
                  "'clear fabric forwarding dup-host ip <address> vrf <vrf>' (documented in the NX-OS 10.6(x) VXLAN guide).",
    },
    {
        'id': 'EVPN_MAC_FROZEN',
        'pattern': re.compile(r'L2RIB_UNFREEZE_LIMIT_HIT_MAC_PERMANENTLY_FROZEN'),
        'explanation': 'The MAC was frozen as a duplicate host too many times, so L2RIB now keeps it frozen '
                       'permanently: the host behind it may be unreachable from other VTEPs until the entry is cleared.',
        'action': "See 'show l2rib internal permanently-frozen-list'. The MAC stays in that list while both a local and "
                  'a remote entry for it exist, so remove the duplicate (the second host or the loop) first. The NX-OS '
                  '9.3(x) and 10.2(x) VXLAN guides give no command to clear the list (ask Cisco TAC if the entry '
                  "stays); the 10.6(x) guide documents 'clear l2route evpn mac <mac> <topology> permanently-frozen-list'.",
    },
    {
        'id': 'MCELOG_CORRECTED_THRESHOLD',
        'pattern': re.compile(r'corrected .*memory error count exceeded threshold', re.I),
        'explanation': 'The Linux mcelog daemon on the switch reports corrected (ECC) memory errors '
                       'that crossed a 24-hour threshold. Same root cause as DEVICE_TEST MCE_* messages.',
        'action': 'Correlate with DEVICE_TEST-*-MCE_* messages. If the count keeps growing, collect '
                  "'show tech-support details' and open a Cisco TAC case.",
    },
    {
        'id': 'MCELOG_SOCKET_THRESHOLD',
        'pattern': re.compile(r'socket memory error count\s*\d*\s*exceeded threshold', re.I),
        'explanation': 'The Linux mcelog daemon reports memory errors counted per CPU socket ("fallback" '
                       'when the exact DIMM could not be identified) that crossed the 24-hour threshold. '
                       'Same family as the corrected memory error threshold messages.',
        'action': 'Correlate with DEVICE_TEST-*-MCE_* and other mcelog messages. If the count keeps growing, '
                  "collect 'show tech-support details' and open a Cisco TAC case.",
    },
    {
        'id': 'EDAC_MCE_MEMORY',
        'pattern': re.compile(r'EDAC \S+ MC\d+: MCE memory error|mce: machine check:', re.I),
        'severity': lambda r: 2 if 'UNCORRECTED' in r else 3,
        'explanation': 'Linux kernel EDAC driver reports a machine-check memory error of the CPU memory '
                       'controller (decoded from the MCi_STATUS register). "corrected" means ECC fixed it; '
                       '"memory scrubbing" means the background patrol scrub found it. Repeated errors on the '
                       'same channel or address range point to a failing DIMM.',
        'action': "Compare with mcelog / DEVICE_TEST MCE messages and 'show logging onboard'. Repeated corrected "
                  "errors: open a Cisco TAC case with 'show tech-support details'. Any UNCORRECTED error: "
                  'treat as a hardware failure (RMA).',
    },
    {
        'id': 'STATUS_OK',
        'pattern': re.compile(r'%[A-Z][A-Za-z0-9_\-]*-[0-7]-[A-Z0-9_]*(OK|SUCCESS|ONLINE)\b'),
        'explanation': 'Status message: the component reports that it is OK / loaded successfully. '
                       'The code is not in the System Messages Reference of this release.',
        'action': 'No action is required.',
    },
    {
        'id': 'MCELOG_LOCATION',
        'pattern': re.compile(r'Location:\s*SOCKET', re.I),
        'explanation': 'Location of the memory errors reported by mcelog: CPU socket, channel, DIMM. '
                       '"?" means the exact channel/DIMM could not be resolved.',
        'action': 'Use it to tell TAC where the errors are; no separate action.',
    },
]


def adjust_unknown_code(record: str, match: dict):
    """The line has its own code, but it is not in the catalog and was matched by text similarity:
    keep the line's own severity, and flag the match for review when it comes from another facility."""
    if match.get('method') != 'similarity' or not match.get('results'):
        return match
    from matcher import split_line
    code, fac, _, _ = split_line(record)
    if not code:
        return match
    sev = int(code.split('-')[-2]) if code.split('-')[-2].isdigit() else None
    best = dict(match['results'][0])
    other_facility = not best['code'].upper().startswith((fac or '').upper() + '-')
    if sev is not None:
        best['severity'] = sev
    if other_facility:
        # the closest catalog text is from another facility: show the line's own code, list the others as candidates
        own = {'code': code, 'severity': sev if sev is not None else best['severity'], 'message': '',
               'source': 'not in catalog', 'score': 0.0,
               'explanation': 'This code is not in the Cisco System Messages References used here (9.3, 10.2, 10.4, '
                              '10.6). The closest catalog texts belong to other facilities and are probably unrelated; '
                              'read the message itself.',
               'action': 'Search the code in Cisco documentation or Bug Search; act on the text of the message.'}
        return dict(match, results=[own] + match['results'][:3], needs_review=True)
    return dict(match, results=[best] + match['results'][1:], needs_review=match.get('needs_review', False))


def apply_curated(record: str, match: dict):
    """Replace a weak similarity match with a curated rule when one fits the message text."""
    if match['method'] == 'exact_code':
        return match
    for rule in CURATED:
        if rule['pattern'].search(record):
            # severity from the message code itself, not from the first "-N-" (hostnames like SW-6-319 have one)
            code = re.search(r'%([A-Za-z0-9_\-]+?-([0-7])-[A-Za-z0-9_]+)', record)
            label = code.group(1) if code else ('KERNEL' if record.startswith(('<', '[')) else 'SYSLOG')
            sev = int(code.group(2)) if code else rule.get('severity', lambda r: 5)(record)
            entry = {'code': rule.get('display') if not code and rule.get('display') else f"{label} ({rule['id']})",
                     'severity': sev,
                     'message': '', 'explanation': rule['explanation'], 'action': rule['action'],
                     'source': 'curated', 'score': 1.0}
            return dict(match, method='curated', confidence=1.0, needs_review=False,
                        results=[entry] + match['results'][:2])
    return match


# --- Linux kernel lines ("<6>[    0.036024] Security Framework initialized") -------------------------
# They are not NX-OS system messages, so they are never matched against the Cisco catalog.
# The kernel level <N> uses the same 0-7 scale as syslog severity.
KERNEL_LINE_RE = re.compile(r'^(?:<([0-7])>)?\[\s*([\d.]+)\]\s*(.*)$')
KERNEL_PROBLEM_RE = re.compile(r'Kernel panic|\bpanic\b(?!=)|\bOops\b|\bBUG:|Call Trace|segfault|Out of memory|oom-killer|'
                               r'soft lockup|hard lockup|hung_task|blocked for more than|I/O error|'
                               r'EXT[234]-fs error|Hardware Error|NMI watchdog: BUG|watchdog: .*stuck', re.I)
LEVEL_NAMES = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug']


def classify_kernel(record: str):
    """Match result for a kernel line, or None if it is not one (or a curated rule such as EDAC/MCE applies)."""
    m = KERNEL_LINE_RE.match(record)
    if not m or any(rule['pattern'].search(record) for rule in CURATED):
        return None
    level = int(m.group(1)) if m.group(1) is not None else 6
    if level <= 3 or KERNEL_PROBLEM_RE.search(m.group(3)):
        entry = {'code': 'KERNEL (problem)', 'severity': min(level, 3),
                 'explanation': 'The Linux kernel of NX-OS reports an error (level ' + LEVEL_NAMES[level] +
                                ' or a panic / oops / lockup / hardware-error keyword). Read the text of the line.',
                 'action': "Keep the full 'show logging onboard stack-trace' and 'show system reset-reason'; "
                           'open a Cisco TAC case if the switch reloaded or the error repeats.'}
    else:
        entry = {'code': f'KERNEL ({LEVEL_NAMES[level]})', 'severity': level,
                 'explanation': 'Routine Linux kernel output (boot, memory map, drivers, PCI scan). '
                                'Not an NX-OS system message and not an error by itself.',
                 'action': 'No action is required.'}
    entry.update({'message': '', 'source': 'curated', 'score': 1.0})
    return {'method': 'kernel', 'confidence': 1.0, 'needs_review': False, 'results': [entry]}


ROUTINE_KERNEL_CODE = re.compile(r'KERNEL \((warning|notice|info|debug)\)$')


def is_routine_kernel(match: dict) -> bool:
    return match.get('method') == 'kernel' and match['results'][0]['code'] != 'KERNEL (problem)'


# --- a timestamped line without an NX-OS code ("... HOST stp: Please note that ...", "... HOST netstack: ...") ---
NOCODE_RE = re.compile(r'%[A-Z][A-Za-z0-9_\-]*-[0-7]-[A-Z0-9_]')


SYSMSG_RE = re.compile(r'%(?:USER|DAEMON|CRON|KERN|AUTH|AUTHPRIV|SYSLOG|LOCAL[0-7])-([0-7])-SYSTEM_MSG:\s*(?!.*<<%)'
                       r'(?P<text>.*?)(?:\s+-\s+(?P<proc>[A-Za-z0-9_.\-]+)(?:\[\d+\])?)?'
                       r'(?:\s*\(message repeated \d+ times?\))?\s*$')


def classify_sysmsg(record: str):
    """%USER-3-SYSTEM_MSG: <free text> - securityd: a Linux process wrote free text through a syslog facility.
    It is not an NX-OS message code, so it is not matched against the catalog."""
    m = SYSMSG_RE.search(record.replace('\n', ' '))
    if not m:
        return None
    proc = m.group('proc') or 'process'
    entry = {'code': f'SYSTEM_MSG ({proc})', 'severity': int(m.group(1)), 'message': '', 'source': 'curated',
             'score': 1.0,
             'explanation': f"The process '{proc}' wrote this free text through a Linux syslog facility "
                            '(USER, DAEMON, CRON…). It has no NX-OS message code, so it is not in the Cisco System '
                            'Messages Reference, and its severity is chosen by the process, not by NX-OS.',
             'action': 'Read the text itself. If it repeats or reports a failure, search it in Bug Search with the '
                       'process name.'}
    return {'method': 'curated', 'confidence': 1.0, 'needs_review': False, 'results': [entry]}


IOS_CODE_RE = re.compile(r'%(LINEPROTO|LINK|SYS|SEC_LOGIN|SMART_LIC|ETC|STORM_CONTROL|SPANTREE|DOT1X|ILPOWER|'
                         r'PLATFORM_ENV|STACKMGR|SW_MATM|PM|CDP|DTP|EC|IOSXE_[A-Z_]+)-\d-')
NXOS_CODE_RE = re.compile(r'%(ETHPORT|ETH_PORT_CHANNEL|VSHD|USER|DAEMON|SYSMGR|MODULE|VDC_MGR|VPC|NVE|ACLQOS)-\d-')
CODE_ANY_RE = re.compile(r'%([A-Z][A-Z0-9_]*)-([0-7])-([A-Z0-9_]+)')


def detect_platform(records):
    """'ios' for a Cisco IOS / IOS-XE (Catalyst) log, else 'nxos'. The catalog, bugs and advisories are NX-OS only."""
    ios = sum(1 for r in records if IOS_TS_RE.match(r) or IOS_CODE_RE.search(r))
    nx = sum(1 for r in records if NXOS_CODE_RE.search(r))
    return 'ios' if ios >= 3 and ios > 3 * nx else 'nxos'


def classify_ios(record: str):
    """A record of an IOS / IOS-XE log: shown under its own code, never matched to the NX-OS catalog."""
    m = CODE_ANY_RE.search(record)
    if m:
        code, sev = f'{m.group(1)}-{m.group(2)}-{m.group(3)}', int(m.group(2))
        expl = ('Cisco IOS / IOS-XE message. This tool explains NX-OS messages only, so the text is not matched; '
                'look the code up in the System Message Guide of your IOS-XE release.')
    elif re.search(r'\bNTP\b', record):
        code, sev = 'NTP (IOS text)', 5 if 'lost' in record.lower() else 6
        expl = 'IOS-XE NTP process output (sync lost / regained, selected peer).'
    else:
        code, sev = 'NO CODE (IOS text)', 6
        expl = 'Text without a message code (debug or process output of IOS-XE).'
    return {'method': 'curated', 'confidence': 1.0, 'needs_review': False,
            'results': [{'code': code, 'severity': sev, 'message': '', 'source': 'IOS', 'score': 1.0,
                         'explanation': expl, 'action': ''}]}


def classify_nocode(record: str, force: bool = False):
    """A daemon printed text without a message code: do not force a catalog match on it.
    force: the paste also holds coded syslog lines, so an uncoded line is context, never a catalog match."""
    ts, _ = record_meta(record)
    if (not ts and not force) or NOCODE_RE.search(record) or any(c['pattern'].search(record) for c in CURATED):
        return None
    entry = {'code': 'NO CODE (daemon text)', 'severity': 6, 'message': '', 'source': 'curated', 'score': 1.0,
             'explanation': 'A process printed this text without an NX-OS message code, so it is not in the Cisco '
                            'System Messages Reference. Usually informational; read the text itself.',
             'action': 'No action is required unless the text itself reports a failure.'}
    return {'method': 'nocode', 'confidence': 1.0, 'needs_review': False, 'results': [entry]}


# --- internal event-history ("show system internal <comp> event-history ..."): traces, not log messages -----------
# "2026 Jan 30 14:21:16.212236: E_MTS_RX    [RSP] Opc:..." / "...: E_DEBUG    l2fm [24163]: l2fm_macdb_insert(...)"
EVENT_HISTORY_RE = re.compile(r'^\d{4}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\.\d+:\s+(E_[A-Z_]+)(?:\s+(\w+)\s+\[\d+\]:)?')


def split_event_history(records):
    """Take the internal event-history entries out of the records; return (other records, note or None)."""
    keep, kinds, comps, days = [], {}, {}, set()
    for rec in records:
        m = EVENT_HISTORY_RE.match(rec)
        if not m:
            keep.append(rec)
            continue
        kinds[m.group(1)] = kinds.get(m.group(1), 0) + 1
        if m.group(2):
            comps[m.group(2)] = comps.get(m.group(2), 0) + 1
        days.add(' '.join(rec.split()[:3]))
    if not kinds:
        return records, None
    n = sum(kinds.values())
    what = ', '.join(f'{k} {v}' for k, v in sorted(kinds.items(), key=lambda x: -x[1]))
    comp = (' from ' + ', '.join(sorted(comps))) if comps else ''
    when = sorted(days)
    note = (f"{n} internal event-history entries{comp} ({what}; {when[0]}" + (f" \u2013 {when[-1]}" if len(when) > 1 else '')
            + "): output of 'show system internal ... event-history', internal traces for Cisco TAC, not log messages. "
              "They are not matched to the System Messages Reference and not counted in the summary.")
    return keep, note


# --- MAC moves: L2FM disables learning, EVPN L2RIB freezes duplicate hosts -----------------------------------------
MAC_FLAP_RE = re.compile(r'L2FM_MAC_FLAP_DISABLE_LEARN: Disabling learning in vlan (\d+)')
DUP_HOST_RE = re.compile(r'L2RIB_DUPLICATE_HOST_DURING_(LOCAL|REMOTE)_UPDATE\w*: Detected duplicate host MAC '
                         r'([0-9a-fA-F.]{14}) in topology:\s*(\d+)')
HMM_DUP_RE = re.compile(r'\bhmm: \((\S+)\) \[IPv[46]\] Detected a potential duplicate host (\S+)')
MAC_THEME_CODE_RE = re.compile(r'L2FM_MAC_FLAP|L2RIB_|duplicate host IP')    # these go to the MAC moves theme only
FROZEN_RE = re.compile(r'PERMANENTLY_FROZEN: .*?MAC ([0-9a-fA-F.]{14}) in topology:\s*(\d+)')


def mac_moves(records):
    vlans, dups, frozen, ips, times = {}, {}, [], {}, []
    for rec in records:
        f, d, z, h = MAC_FLAP_RE.search(rec), DUP_HOST_RE.search(rec), FROZEN_RE.search(rec), HMM_DUP_RE.search(rec)
        if not (f or d or z or h):
            continue
        if h:
            ips.setdefault(h.group(2), set()).add(h.group(1))
        ts, _ = record_meta(rec)
        if ts:
            times.append(ts)
        if f:
            vlans[f.group(1)] = vlans.get(f.group(1), 0) + 1
        if d:
            dups.setdefault(d.group(2).lower(), set()).add(d.group(3))
        if z:
            frozen.append((z.group(1).lower(), z.group(2)))
    if not (vlans or dups or frozen or ips):
        return None
    return {'vlans': vlans, 'dups': dups, 'frozen': frozen, 'ips': ips,
            'first': _fmt(min(times)) if times else None, 'last': _fmt(max(times)) if times else None}


def mac_move_theme(mm):
    parts = []
    if mm['vlans']:
        v = sorted(mm['vlans'], key=int)
        parts.append(f"MAC learning disabled {sum(mm['vlans'].values())} times in {len(v)} VLAN(s) "
                     f"({', '.join(v[:10])}{', ...' if len(v) > 10 else ''}) because of too many MAC moves")
    if mm['dups']:
        tops = sorted({t for ts in mm['dups'].values() for t in ts}, key=int)
        parts.append(f"{len(mm['dups'])} duplicate host MAC(s) in {len(tops)} EVPN topology(ies) "
                     f"({', '.join(tops[:10])}{', ...' if len(tops) > 10 else ''})")
    if mm['ips']:
        vrfs = sorted({v for vs in mm['ips'].values() for v in vs})
        parts.append(f"{len(mm['ips'])} possible duplicate host IP(s) in {len(vrfs)} VRF(s) "
                     f"({', '.join(vrfs[:5])}{', ...' if len(vrfs) > 5 else ''})")
    if mm['frozen']:
        parts.append('permanently frozen: ' + ', '.join(f'{m} in topology {t}' for m, t in mm['frozen']))
    macs = set(mm['dups']) | {m for m, _ in mm['frozen']}
    vmware = [m for m in macs if m.startswith('0050.56')]
    when = f" ({mm['first']} \u2013 {mm['last']})" if mm['first'] else ''
    advice = ('; '.join(parts) + when + '. The same MACs were seen in different places again and again: usually a '
              'loop, two active links toward one host, or hosts moving back and forth. ')
    if vmware and len(vmware) * 2 >= len(macs):
        advice += (f'{len(vmware)} of {len(macs)} MACs are VMware virtual NICs (0050.56xx): check the NIC teaming and '
                   'vMotion activity on the ESXi hosts behind these ports. ')
    if mm['dups'] or mm['frozen'] or mm['ips']:
        advice += ('In VXLAN EVPN, 5 moves of a host in 180 s (default) start a 30 s hold-down; after 3 hold-downs '
                   'within 24 h a MAC is frozen permanently (an IP after 5), and it stays frozen while the duplicate '
                   'exists (NX-OS 9.3(x) and 10.2(x) VXLAN configuration guides). Clearing a permanently frozen entry by '
                   "command is documented only in the 10.6(x) guide: 'clear l2route evpn mac <mac> <topology> "
                   "permanently-frozen-list' (MAC), 'clear fabric forwarding dup-host ip <address> vrf <vrf>' (IP). ")
    advice += ("Check 'show mac address-table notification mac-move', where each MAC is learned "
               "('show mac address-table address <mac>', 'show l2route evpn mac all'), and for EVPN "
               "'show l2rib internal permanently-frozen-list' "
               "and 'show fabric forwarding ip local-host-db vrf <vrf>' (D = duplicate, DF = duplicate and frozen). "
               "To stop a loop automatically, Cisco describes 'mac address-table loop-detect port-down' "
               '(TAC note 213906, Nexus 9000 MAC move troubleshooting).')
    return {'theme': 'MAC moves / duplicate hosts', 'events': sum(mm['vlans'].values()) + len(mm['dups']) + len(mm['frozen']) + len(mm['ips']),
            'codes': [], 'worst_severity': 2, 'pattern': True, 'advice': advice}


# --- the switch reloaded: a boot sequence in the log ---------------------------------------------------------------
BOOT_MARK_RE = re.compile(r'(?P<restore><<%ASCII-CFG-2-CONF_CONTROL>> Binary restore)|(?P<online>%VDC_MGR-2-VDC_ONLINE)|'
                          r'(?P<sup>%MODULE-5-ACTIVE_SUP_OK)|(?P<ready>%ASCII-CFG-2-CONF_CONTROL: System ready)|'
                          r'(?P<create>%VDC_MGR-5-VDC_STATE_CHANGE: vdc 1 state changed to create)')
BOOT_GRACE_S = 120          # ports, port-channels and adjacencies come up during this time after 'System ready'
PC_UP_LINE_RE = re.compile(r'Interface (port-channel\d+) is up\b')


def boot_window(records):
    """(start, end, facts) when the log holds a switch boot sequence (at least two markers), else None."""
    marks, stamped = {}, []
    for rec in records:
        ts, _ = record_meta(rec)
        if ts:
            stamped.append((ts, rec))
        m = BOOT_MARK_RE.search(rec)
        if m and ts:
            marks.setdefault(m.lastgroup, ts)
    if len(marks) < 2:
        return None
    first = min(marks.values())
    start = min((t for t, _ in stamped if first - timedelta(seconds=60) <= t <= first), default=first)
    ready = marks.get('ready')
    end = (ready or max(marks.values())) + timedelta(seconds=BOOT_GRACE_S)
    before = [t for t, _ in stamped if t < start]
    pcs = {}
    for t, rec in stamped:
        u = PC_UP_LINE_RE.search(rec)
        if u and start <= t <= end:
            pcs.setdefault(u.group(1), t)
    return start, end, {'marks': marks, 'ready': ready, 'gap_from': max(before) if before else None, 'pc_up': pcs}


def reload_theme(bw, ports_down):
    start, end, f = bw
    m = f['marks']
    steps = [f"boot from {_fmt(start)}"]
    for key, label in (('restore', "configuration restored"), ('online', 'vdc online'), ('ready', "'System ready'")):
        if key in m:
            steps.append(f"{label} {_fmt(m[key])[-8:]}")
    if f['pc_up']:
        steps.append('port-channels up: ' + ', '.join(f"{p.replace('port-channel', 'Po')} {_fmt(t)[-8:]}"
                                                     for p, t in sorted(f['pc_up'].items(), key=lambda x: x[1])))
    before = (f"no log lines between {_fmt(f['gap_from'])} and the boot" if f['gap_from']
              else 'the log before the boot is not in this fragment')
    advice = ('; '.join(steps) + f"; {before}. The switch reloaded or was power-cycled. Messages during the start-up "
              '(power supplies and fans found, port-channels created and down, modules online, adjacencies coming up) '
              'are part of the boot, not separate faults. Find the reason: '
              "'show system reset-reason' (last reset reasons with time, service and NX-OS version), 'show logging "
              "onboard' (reset reason, stack trace), 'show cores' and 'show version' (NX-OS 9.3(x) troubleshooting "
              "guide, 'Unrecoverable System Restarts'). The log file is not kept across a reload, but up to 100 messages of severity 0\u20132 from "
              "before it are kept in 'show logging nvram'. On a vPC peer, the peer-link and vPCs went down at the same time.")
    if ports_down:
        advice += f" Port-channels down during the boot (normal at start-up): {', '.join(ports_down)}."
    return {'theme': 'Switch reload', 'events': len(m), 'codes': [], 'worst_severity': 1, 'pattern': True,
            'advice': advice}


# --- transceivers the switch does not support -------------------------------------------------------------------------
UNSUP_RE = re.compile(r'IF_UNSUPPORTED_TRANSCEIVER: Transceiver on interface (\S+) is not supported')
PORT_STATE_RE = re.compile(r'Interface (Ethernet\d+/\d+(?:/\d+)?) is (up|down \(([^)]*)\))')


def compact_ports(ports):
    """['Ethernet1/2', 'Ethernet1/3', 'Ethernet1/5'] -> 'Eth1/2-3, Eth1/5'"""
    keyed = sorted({tuple(map(int, re.findall(r'\d+', p))) for p in ports})
    out, run = [], []
    for k in keyed + [None]:
        if run and k and k[:-1] == run[-1][:-1] and k[-1] == run[-1][-1] + 1:
            run.append(k)
            continue
        if run:
            a, b = run[0], run[-1]
            out.append('Eth' + '/'.join(map(str, a)) + (f'-{b[-1]}' if b != a else ''))
        run = [k] if k else []
    return ', '.join(out)


def unsupported_transceivers(records):
    ports, state = [], {}
    for rec in records:
        u = UNSUP_RE.search(rec)
        if u and u.group(1) not in ports:
            ports.append(u.group(1))
        st = PORT_STATE_RE.search(rec)
        if st:
            state[st.group(1)] = 'admin down' if (st.group(3) or '').startswith('Administratively') else st.group(2).split()[0]
    if not ports:
        return None
    live = [p for p in ports if state.get(p) != 'admin down']
    advice = (f"{len(ports)} port(s) report a transceiver the switch does not support: {compact_ports(ports)}. "
              + (f"Not shut down: {compact_ports(live)}. " if live else 'All of them are administratively down. ')
              + "Compare the optics with the Cisco transceiver compatibility matrix for this switch and NX-OS release "
                "('show interface <port> transceiver details' shows the vendor and part number); unsupported optics "
                'may not come up or may behave unpredictably, and Cisco TAC may not support those links.')
    return {'theme': 'Unsupported transceivers', 'events': len(ports), 'codes': [], 'worst_severity': 3,
            'pattern': True, 'advice': advice}


# --- repeating patterns: a port that keeps losing its transceiver or its link -----------------------------------
HW_RE = re.compile(r'%ETHPORT-\d-IF_HARDWARE: Interface (\S+?), hardware type changed to No-Transceiver')
LINKDOWN_RE = re.compile(r'%ETHPORT-\d-IF_DOWN_(?:LINK_FAILURE|NONE): Interface (\S+) is down \((Link failure|Transceiver Absent)')
FLAP_MIN = 3


def flapping(records):
    """Ports with at least FLAP_MIN transceiver losses (or link failures): {port: {...}}."""
    ev = {}
    for r in records:
        ts, _ = record_meta(r)
        m = HW_RE.search(r)
        kind = 'transceiver' if m else None
        if not m:
            m = LINKDOWN_RE.search(r)
            kind = 'link' if m and m.group(2) == 'Link failure' else None
        if kind and ts:
            ev.setdefault((m.group(1).rstrip(','), kind), []).append(ts)
    out = {}
    for (port, kind), times in ev.items():
        if len(times) >= FLAP_MIN:
            times.sort()
            gaps = sorted((b - a).total_seconds() for a, b in zip(times, times[1:]))
            out[port] = {'kind': kind, 'count': len(times), 'first': _fmt(times[0]), 'last': _fmt(times[-1]),
                         'interval_s': int(gaps[len(gaps) // 2]) if gaps else None}
    return out


DISPUTE_RE = re.compile(r'STP-\d-DISPUTE_(DETECTED|CLEARED): Dispute (?:detected|resolved) (?:on|for) port (\S+) '
                        r'on VLAN0*(\d+)')


def stp_disputes(records):
    """STP dispute storms per port: {port: {detected, cleared, vlans, open, first, last}}."""
    out = {}
    for r in records:
        m = DISPUTE_RE.search(r)
        if not m:
            continue
        ts, _ = record_meta(r)
        kind, port, vlan = m.group(1), m.group(2), int(m.group(3))
        d = out.setdefault(port, {'detected': 0, 'cleared': 0, 'vlans': set(), 'state': {}, 'times': []})
        d['detected' if kind == 'DETECTED' else 'cleared'] += 1
        d['vlans'].add(vlan)
        d['state'][vlan] = kind
        if ts:
            d['times'].append(ts)
    for d in out.values():
        times = sorted(d.pop('times'))
        d['first'], d['last'] = (_fmt(times[0]), _fmt(times[-1])) if times else (None, None)
        d['days'] = sorted({t.strftime('%d %b') for t in times})
        d['open'] = sorted(v for v, k in d.pop('state').items() if k == 'DETECTED')
        d['vlans'] = sorted(d['vlans'])
    return out


# --- neighbours from 'show cdp neighbors' / 'show port-channel summary' pasted with the log -----
CDP_HEAD_RE = re.compile(r'^\s*Device[- ]ID\s+Local Intrfce', re.I)
CDP_ROW_RE = re.compile(r'^(?P<dev>\S+)?\s+(?P<local>(?:mgmt\d+|Eth\S+|Po\d+))\s+(?P<hold>\d+)\s+'
                        r'(?P<cap>(?:[A-Za-z]\s+)+)(?P<plat>\S.*?)\s+(?P<port>\S+)\s*$')
PC_ROW_RE = re.compile(r'^\s*\d+\s+Po(\d+)\(\w+\)\s+\S+\s+\S+\s+(.*)$')
PC_MEMBER_RE = re.compile(r'(Eth\d+/\d+(?:/\d+)?)\(\w+\)')


def port_key(name):
    """'Ethernet1/2', 'Eth1/2' -> 'eth1/2'; 'port-channel10', 'Po10' -> 'po10'."""
    n = name.strip().lower()
    n = re.sub(r'^ethernet', 'eth', n)
    return re.sub(r'^(?:port-channel|po)', 'po', n)


def neighbor_context(raw):
    """{port_key: 'Eth1/2, Eth1/47 -> HOST (platform; remote ports)'} from NX-OS CLI tables in the pasted text."""
    cdp, members, dev, in_cdp = {}, {}, None, False
    for line in (raw or '').splitlines():
        if CDP_HEAD_RE.match(line):
            in_cdp, dev = True, None
            continue
        if in_cdp:
            if re.match(r'^\s*Total (?:cdp )?entries', line, re.I):
                in_cdp = False
                continue
            m = CDP_ROW_RE.match(line)
            if m:
                host = m.group('dev') or dev
                if host:
                    host = re.sub(r'\(.*\)$', '', host).split('.')[0]
                    cdp[port_key(m.group('local'))] = (host, m.group('plat').strip(), m.group('port'))
                dev = None
            elif re.match(r'^\S+\s*$', line):
                dev = line.strip()          # long Device-ID: the rest of the row is on the next line
            continue
        m = PC_ROW_RE.match(line)
        if m:
            members['po' + m.group(1)] = PC_MEMBER_RE.findall(m.group(2))
    ctx = {}
    for port, (host, plat, rport) in cdp.items():
        ctx[port] = f'{host} ({plat}, {rport})'
    for po, mem in members.items():
        far = {}
        for e in mem:
            n = cdp.get(port_key(e))
            if n:
                far.setdefault((n[0], n[1]), []).append(n[2])
        if mem:
            ctx[po] = ', '.join(mem) + (' \u2192 ' + '; '.join(f'{h} ({p}; {", ".join(r)})' for (h, p), r in far.items())
                                        if far else '')
    return ctx


PORT_IN_TEXT_RE = re.compile(r'\b((?:Ethernet|Eth|port-channel|Po)\d+(?:/\d+){0,2})\b')


def annotate_neighbors(summary, ctx):
    """Name what is behind the ports that per-port themes talk about."""
    if not ctx:
        return summary
    used = []
    for t in summary.get('themes', []):
        m = re.match(r'^(.*\bon )(\S+)$', t.get('theme', ''))
        if m and port_key(m.group(2)) in ctx:
            t["theme"] = f"{t['theme']} \u2014 {ctx[port_key(m.group(2))]}"
            used.append(port_key(m.group(2)))
        elif t.get('pattern'):
            shown = set()       # members already named inside a port-channel's note are not repeated

            def rep(mm):
                k = port_key(mm.group(1))
                if k in ctx and k not in shown:
                    shown.add(k)
                    if k.startswith('po'):
                        shown.update(port_key(e) for e in ctx[k].split(' \u2192 ')[0].split(', '))
                    used.append(k)
                    return f'{mm.group(1)} ({ctx[k]})'
                return mm.group(1)
            t['advice'] = PORT_IN_TEXT_RE.sub(rep, t.get('advice', ''), count=0)
    if used:
        summary.setdefault('notes', []).append(
            "Neighbours are taken from 'show cdp neighbors' and 'show port-channel summary' in the pasted text.")
    return summary


PC_ALLDOWN_RE = re.compile(r'Interface (port-channel\d+) is down \(No operational members\)')
PC_UP_RE = re.compile(r'Interface (port-channel\d+) is up\b')
PC_MEMBER_DOWN_RE = re.compile(r'(port-channel\d+): (Ethernet\d+/\d+(?:/\d+)?) is down')
IF_DOWN_REASON_RE = re.compile(r'Interface (\S+?) is down ?\(([^)]+)\)')


def pc_outages(records):
    """Port-channels that lost all members: [{port, start, end, seconds, members, config}] (config: after a config change)."""
    member_of, reason, open_, out = {}, {}, {}, []
    for r in records:
        ts, _ = record_meta(r)
        m = PC_MEMBER_DOWN_RE.search(r)
        if m:
            member_of[m.group(2)] = m.group(1)
            open_.setdefault('_pending', {}).setdefault(m.group(1), []).append(m.group(2))
        m = IF_DOWN_REASON_RE.search(r)
        if m:
            reason[m.group(1)] = m.group(2)
            if m.group(2) == 'Config change':
                po = m.group(1) if m.group(1).startswith('port-channel') else member_of.get(m.group(1))
                if po:
                    open_.setdefault('_cfg', set()).add(po)
        m = PC_ALLDOWN_RE.search(r)
        if m and ts and m.group(1) not in open_:
            po = m.group(1)
            open_[po] = {'port': po, 'start': ts, 'members': open_.get('_pending', {}).pop(po, [])}
        m = PC_UP_RE.search(r)
        if m and m.group(1) in open_ and ts:
            o = open_.pop(m.group(1))
            cfg = m.group(1) in open_.get('_cfg', set())
            open_.get('_cfg', set()).discard(m.group(1))
            out.append({'port': o['port'], 'start': _fmt(o['start']), 'end': ts.strftime('%H:%M:%S'),
                        'seconds': int((ts - o['start']).total_seconds()), 'config': cfg,
                        'members': [f"{e} ({reason.get(e, 'down')})" for e in dict.fromkeys(o['members'])]})
        elif m:
            open_.get('_pending', {}).pop(m.group(1), None)
    for po, o in open_.items():
        if not po.startswith('_'):
            out.append({'port': po, 'start': _fmt(o['start']), 'end': None, 'seconds': None,
                        'config': po in open_.get('_cfg', set()),
                        'members': [f"{e} ({reason.get(e, 'down')})" for e in dict.fromkeys(o['members'])]})
    return out


OK_CODE_RE = re.compile(r'-[0-7]-[A-Z0-9_]*(OK|SUCCESS|ONLINE)\b|STATUS_OK')


def is_ok(code: str) -> bool:
    """'Power supply ok', 'Fan module ok', '... LOAD_SUCCESS': good news, not a problem (even at severity 2)."""
    return bool(OK_CODE_RE.search(code or ''))


# --- summary ------------------------------------------------------------------------------------
THEMES = [
    ('Kernel problems', re.compile(r'KERNEL \(problem\)'),
     "The NX-OS Linux kernel logged an error, panic or lockup. Keep the full OBFL stack trace and "
     "'show system reset-reason', and open a Cisco TAC case."),
    ('Memory errors (hardware)', re.compile(r'MCE|memory error|ECC|DIMM|mcelog', re.I),
     'Correctable memory errors keep crossing thresholds: the hardware is likely degrading. '
     "Collect 'show tech-support details', open a Cisco TAC case and plan a module/DIMM replacement "
     'in a maintenance window. Watch for uncorrectable errors or a module reset.'),
    ('Power / fans / temperature', re.compile(r'\bPS_|POWER|\bFAN|\bTEMP(?!ORAR)|THERMAL', re.I),
     "Check 'show environment' and 'show module'; replace the failed PSU/fan tray, check airflow."),
    ('Traffic storms', re.compile(r'STORM_CONTROL|\bstorm detected\b', re.I),
     'Storm control dropped broadcast/multicast/unicast flooding on a port. Find what is connected there '
     "('show cdp neighbors', MAC table) and look for a loop or a misbehaving device; check the storm-control level."),
    ('Port-channel bundling', re.compile(r'L3DONTBNDL|LACP currently not enabled|not bundl|BNDL', re.I),
     "Members left the port-channel because LACP was not running on the remote side. Check 'show lacp neighbor' "
     "/ 'show etherchannel summary' on both ends and whether the far end was reloading or reconfigured."),
    ('Time sync (NTP)', re.compile(r'\bNTP\b|Clock synchronization lost', re.I),
     "NTP lost and regained sync or a peer was unreachable. Check 'show ntp associations' / 'show ntp peer-status', "
     'server reachability and stratum; frequent changes between two peers point to unstable servers or path.'),
    ('Interfaces / optics', re.compile(r'IF_DOWN|LINK_FAIL|SFP|TRANSCEIVER|ETHPORT|\bLINK\b|LINEPROTO', re.I),
     "Check cabling and optics ('show interface transceiver details'), then the remote side."),
    ('Routing adjacencies', re.compile(r'BGP|OSPF|ISIS|EIGRP|ADJCHANGE|NEIGHBOR', re.I),
     'Check whether adjacencies flap together (common cause: link or CPU), then timers and peer state.'),
    ('Spanning tree', re.compile(r'^STP-\d-(?!DISPUTE_)'),
     "Check 'show spanning-tree summary' and 'show spanning-tree inconsistentports'; topology changes and "
     "blocked ports usually point to a loop, a one-way link or a configuration mismatch on a trunk."),
    ('Logins / AAA', re.compile(r'AUTH(?:PRIV)?-\d-SYSTEM_MSG|Authentication fail|illegal user|TACACS|RADIUS|'
                                r'\bAAA[-_]|LOGIN_FAIL', re.I),
     "Failed logins: check the source address and the user name ('illegal user' = a name that does not exist), "
     "AAA server reachability ('show tacacs-server', 'show aaa authentication'), and whether it is a typo or a scan."),
    ('Smart Licensing', re.compile(r'SMART_LIC|LICMGR|\bCSSM\b', re.I),
     "The switch could not reach Cisco Smart Software Manager (CSSM) or a satellite/on-prem server, or its "
     "licence registration changed. Check 'show license status' (last communication, registration, transport) "
     "and DNS, proxy and HTTPS reachability to the licence server."),
    # 'ospf-CORE' (an OSPF instance name) must not look like a core dump
    ('Processes / software', re.compile(r'SYSMGR|\bcore (?:dump|file)|\bshow cores\b|CRASH|\bHAP\b|'
                                        r'SERVICE_CRASHED|\brestarted\b', re.I),
     "Check 'show cores' and 'show system reset-reason'; a known bug may match the NX-OS release."),
]
PRIORITY_THEMES = {'Traffic storms'}     # shown first, like detected patterns: a storm usually explains the rest
NO_ACTION = re.compile(r'^\s*no (special )?action is required', re.I)


def _parse_fmt(text, ref):
    """Back from _fmt ('Jan 16 14:56:05') to a datetime in the year of ref."""
    try:
        return datetime.strptime(f'{ref.year} {text}', '%Y %b %d %H:%M:%S')
    except (TypeError, ValueError):
        return ref - timedelta(days=1)


def _fmt(ts):
    return ts.strftime('%b %d %H:%M:%S') if ts else None


def summarize(records, matches):
    groups = {}
    times = []
    # a record without a year ("Feb  1 12:38:35 %FW_APP-...") takes the year of the records that have one
    years = [record_meta(r)[0].year for r in records if record_meta(r)[0] and record_meta(r)[0].year != 1900]
    default_year = max(years) if years else None
    for rec, m in zip(records, matches):
        best = m['results'][0]
        ts, host = record_meta(rec)
        if ts and ts.year == 1900 and default_year:
            ts = ts.replace(year=default_year)
        if ts:
            times.append(ts)
        g = groups.setdefault(best['code'], {
            'code': best['code'], 'severity': best['severity'], 'count': 0, 'first': None, 'last': None,
            'hosts': set(), 'explanation': best['explanation'], 'action': best['action'],
            'source': best['source'], 'needs_review': False, 'text': ''})
        g['count'] += 1
        g['needs_review'] = g['needs_review'] or m.get('needs_review', False)
        g['text'] += ' ' + rec
        if host:
            g['hosts'].add(host)
        if ts:
            g['first'] = min(g['first'] or ts, ts)
            g['last'] = max(g['last'] or ts, ts)

    bw = boot_window(records)
    if bw:      # messages that all fall inside the boot are start-up noise: marked, sorted after the others
        bs, be = bw[0], bw[1]
        for g in groups.values():
            g['boot'] = bool(g['first'] and g['last'] and g['first'] >= bs and g['last'] <= be)
    ordered = sorted(groups.values(), key=lambda g: (g['needs_review'], is_ok(g['code']), g.get('boot', False),
                                                     g['severity'], -g['count']))

    themes = []
    for name, rx, advice in THEMES:
        hit = [g for g in ordered if not g['needs_review'] and not is_ok(g['code'])
               and not ROUTINE_KERNEL_CODE.match(g['code'])
               and (g['code'] != 'KERNEL (problem)' or name == 'Kernel problems')
               and 'DISPUTE_' not in g['code']        # STP disputes get their own per-port theme below
               and not MAC_THEME_CODE_RE.search(g['code'])   # MAC moves / duplicate hosts: own theme below
               and 'UNSUPPORTED_TRANSCEIVER' not in g['code']   # own theme below
               and not g.get('boot')                         # start-up messages: the reload theme explains them
               and rx.search(g['code'] + ' ' + g['text'] + ' ' + g['explanation'])]
        if hit:
            themes.append({'theme': name, 'events': sum(g['count'] for g in hit),
                           'codes': [g['code'] for g in hit], 'worst_severity': min(g['severity'] for g in hit),
                           'advice': advice, 'pattern': name in PRIORITY_THEMES})
    flaps = flapping(records)
    for kind, name, advice in (
            ('transceiver', 'Transceiver flapping',
             'The switch keeps losing and re-detecting the transceiver in these ports. Typical causes: a faulty, '
             'unsupported or badly seated transceiver. Check \'show interface <port> transceiver details\', reseat it, '
             'then try a known-good supported optic.'),
            ('link', 'Link flapping',
             'These links keep going down with "Link failure". Check the cable/optics on both ends, '
             '\'show interface <port> transceiver details\' (light levels) and the error counters.')):
        ports = {p: f for p, f in flaps.items() if f['kind'] == kind}
        if ports:
            detail = '; '.join(f"{p}: {f['count']} times, {f['first']} – {f['last']}" +
                               (f", about every {round(f['interval_s'] / 60, 1)} min" if f['interval_s'] else '')
                               for p, f in sorted(ports.items()))
            themes.append({'theme': name, 'events': sum(f['count'] for f in ports.values()),
                           'codes': [], 'worst_severity': 3, 'advice': detail + '. ' + advice, 'pattern': True})
    outages = [o for o in pc_outages(records) if not o['config']]
    boot_pcs = []
    if bw:      # a port-channel that went down during the boot is not an outage of its own
        boot_pcs = [o['port'] for o in outages if bw[0] <= _parse_fmt(o['start'], bw[0]) <= bw[1]]
        outages = [o for o in outages if o['port'] not in boot_pcs]
        themes.append(reload_theme(bw, boot_pcs))
    ut = unsupported_transceivers(records)
    if ut:
        themes.append(ut)
    if outages:
        ports = list(dict.fromkeys(o['port'] for o in outages))
        detail = '; '.join(
            f"{o['port']}: {o['start']} \u2013 {o['end'] or 'still down at the end of the log'}"
            + (f" ({o['seconds']} s)" if o['seconds'] is not None else '')
            + (', members down: ' + ', '.join(o['members']) if o['members'] else '') for o in outages)
        themes.append({
            'theme': (f'Port-channel down on {ports[0]}' if len(ports) == 1 else f'Port-channels down ({len(ports)})'),
            'events': len(outages), 'codes': [], 'worst_severity': 3, 'pattern': True,
            'advice': (detail + '. All members went down at once, so traffic through the port-channel stopped. '
                       "Look at the neighbour's log for the same minute, then 'show port-channel summary', "
                       "'show lacp counters' and the member interfaces; a member suspended right after it came back "
                       'usually means it was not yet receiving LACP from the far end.')})
    for port, d in sorted(stp_disputes(records).items()):
        state = (f"{len(d['open'])} VLAN(s) still in dispute at the end of the log ({', '.join(map(str, d['open'][:10]))})"
                 if d['open'] else 'all disputes resolved by the end of the log')
        themes.append({
            'theme': f'STP dispute on {port}', 'events': d['detected'] + d['cleared'], 'codes': [],
            'worst_severity': 2, 'pattern': True,
            'advice': (f"{d['detected']} detected / {d['cleared']} resolved on {len(d['vlans'])} VLAN(s), "
                       f"{d['first']} – {d['last']} (days: {', '.join(d['days'])}); {state}. "
                       'A dispute means the neighbour on this port does not accept the superior BPDUs this switch '
                       'sends: usually a one-way link, or the two ends disagree on the VLANs or STP mode of the '
                       "trunk. Check 'show spanning-tree inconsistentports', 'show spanning-tree interface "
                       f"{port} detail', and compare allowed VLANs, native VLAN and STP mode/priority on both ends.")})
    mm = mac_moves(records)
    if mm:
        themes.append(mac_move_theme(mm))
    # most severe first; on equal severity a diagnosed incident (pattern theme) before a generic group
    themes.sort(key=lambda t: (t['worst_severity'], not t.get('pattern', False), -t['events']))

    actions, seen = [], set()
    NO_ACTION_CODE = re.compile(r'IF_DOWN_ADMIN_DOWN$')
    for g in ordered:
        if g.get('boot') and 'UNSUPPORTED_TRANSCEIVER' not in g['code']:
            continue    # start-up messages: the reload theme says what to do
        if g['needs_review'] or not (g['action'] or '').strip() or NO_ACTION.match(g['action']) or g['action'] in seen:
            continue
        if g['code'].startswith('SYSTEM_MSG') or NO_ACTION_CODE.search(g['code']):
            continue    # free daemon text (generic advice) / a port shut on purpose ("Perform 'no shutdown'" is noise)
        seen.add(g['action'])
        actions.append({'code': g['code'], 'action': g['action'], 'source': g['source']})

    # Cisco often says "No action is required" in the action field while the explanation
    # asks for a TAC case; surface that instead of hiding it.
    contradict = [g['code'] for g in ordered
                  if NO_ACTION.match(g['action']) and re.search(r'TAC|Support case|show tech', g['explanation'], re.I)]
    notes = [f"{', '.join(contradict)}: the Cisco 'action' field says no action is required, but the "
             "explanation asks to collect 'show tech' and open a Support case."] if contradict else []
    routine = [g for g in ordered if ROUTINE_KERNEL_CODE.match(g['code'])]
    if routine:
        notes.append(f"{sum(g['count'] for g in routine)} routine Linux kernel messages (boot, memory map, drivers): "
                     "not NX-OS system messages and not errors by themselves.")
    ok = [g for g in ordered if is_ok(g['code'])]
    if ok:
        notes.append(f"{sum(g['count'] for g in ok)} OK / success status messages "
                     f"({', '.join(g['code'] for g in ok)}): good news, not counted as problems.")
    codes = ' '.join(g['code'] for g in ordered)
    if 'MCELOG_LOCATION' in codes and not re.search(r'MCELOG_(CORRECTED|SOCKET)_THRESHOLD|EDAC_MCE', codes):
        notes.append("Only mcelog 'Location' lines are here: they say where the memory errors are, not how many. "
                     "Run 'show logging logfile | i mcelog' to see the error counts and thresholds.")

    return {
        'records': len(records),
        'recognized': sum(1 for m in matches if not m.get('needs_review')),
        'needs_review': sum(1 for m in matches if m.get('needs_review')),
        'hosts': sorted({h for g in groups.values() for h in g['hosts']}),
        'period': {'first': _fmt(min(times)) if times else None, 'last': _fmt(max(times)) if times else None},
        'headline': themes[0]['theme'] if themes else
                    ('Routine kernel output, no errors' if routine and len(routine) == len(ordered) else None),
        'themes': themes,
        'groups': [{k: (sorted(v) if isinstance(v, set) else _fmt(v) if isinstance(v, datetime) else v)
                    for k, v in g.items() if k != 'text'} for g in ordered],
        'actions': actions,
        'notes': notes,
        'disclaimer': 'Rule-based summary. Texts marked "curated" are written for this tool, not taken from Cisco documentation.',
    }


# --- Cisco security advisories (PSIRT openVuln) for the stated NX-OS version ----------------------------------------
SIR_ORDER = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Informational': 4}


def psirt_summary(data, version, top=10):
    """Advisories that Cisco Software Checker lists for this version on Nexus 9000 (None if not fetched)."""
    if not data or not version:
        return None
    advs = (data.get('versions') or {}).get(version)
    if advs is None:
        err = (data.get('errors') or {}).get(version, '')
        note = ('Cisco Software Checker (PSIRT openVuln API) has no data for this NX-OS version, so security '
                'advisories cannot be listed here; check the Cisco Security Advisories page.'
                if '406' in err or 'not in Cisco Software Checker' in err
                else 'Security advisories were not fetched for this version.')
        return {'version': version, 'fetched': data.get('fetched'), 'available': False, 'items': [], 'counts': {},
                'note': note}
    advs = sorted(advs, key=lambda a: (SIR_ORDER.get(a.get('sir'), 9), a.get('published') or ''), reverse=False)
    counts = collections.Counter(a.get('sir') or 'Unknown' for a in advs)
    return {'version': version, 'fetched': data.get('fetched'), 'available': True, 'total': len(advs),
            'counts': dict(sorted(counts.items(), key=lambda kv: SIR_ORDER.get(kv[0], 9))),
            'items': advs[:top],
            'note': 'Cisco Security Advisories from the PSIRT openVuln API (Cisco Software Checker) for this NX-OS '
                    'version on Nexus 9000. They apply to the version, not to the log; check each advisory for '
                    'the features it needs.'}


# ---------- a running-config pasted into the log page ----------
CONFIG_LINE_RE = re.compile(r'^(?:feature \S|interface \S|vlan \d|vrf context \S|router (?:bgp|ospf|isis)\b|'
                            r'hostname \S|ip access-list \S|route-map \S|line (?:vty|console)|'
                            r'\s+(?:switchport|vn-segment|ip address|description|no shutdown|mtu|vrf member|'
                            r'channel-group|encapsulation|ip router|neighbor|address-family|route-target)\b)')
LOG_LINE_RE = re.compile(r'%[A-Z0-9_]+-\d-[A-Z0-9_]+|^\s*<\d>\s*\[|^\d{4} \w{3} +\d+ \d\d:\d\d:\d\d|'
                         r'^\w{3} +\d+ \d\d:\d\d:\d\d')


def is_running_config(lines):
    """True when the pasted text is mostly a 'show running-config', not log messages."""
    lines = [l for l in lines if l.strip()]
    if not lines:
        return False
    cfg = sum(1 for l in lines if CONFIG_LINE_RE.match(l))
    log = sum(1 for l in lines if LOG_LINE_RE.search(l))
    header = any(l.startswith('!Command: show running-config') for l in lines[:20])
    return (header and log < len(lines) * 0.2) or (cfg >= 20 and cfg > 3 * log and cfg >= len(lines) * 0.3)
