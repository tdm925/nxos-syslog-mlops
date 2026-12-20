"""Which Cisco security advisories apply to one switch, judged from its configuration.

Cisco Software Checker lists advisories per NX-OS version. Most of them need a feature that may not be
enabled (NX-API, MPLS OAM, IS-IS, ...), so the list for a version overstates the risk for a given switch.
Each rule below says what the advisory needs, taken from the "Vulnerable Products" section of the advisory.

Only a few kinds of lines are read from the pasted text: 'feature ...', 'show feature' rows, and some
global commands (cdp, ipv6, dhcp relay, mpls, bash shell, vty access-class, password strength-check,
vlan vn-segment / vrf vni). Nothing is stored or logged; the text is dropped after the request.

Statuses:
    applies         - the feature the advisory needs is configured; a mitigation is given where one exists
    upgrade_only    - applies whatever the configuration (or needs only a login); only a fixed release helps
    check           - depends on something the configuration does not show (e.g. user roles)
    not_applicable  - the feature is not configured, or the platform is a different one
"""
import re

VERSION_RE = re.compile(r'^(\d+)\.(\d+)\((\d+)([a-z]?)\)$')


def vkey(v):
    m = VERSION_RE.match(v or '')
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)) if m else None


def train(v):
    k = vkey(v)
    return k[:2] if k else None


# ---------- facts from a running-config or 'show feature' ----------
FEATURE_RE = re.compile(r'^\s*feature\s+(.+?)\s*$', re.M)
SHOW_FEATURE_RE = re.compile(r'^\s*([a-z0-9_+-]+)\s+\d+\s+enabled\b', re.M | re.I)
CONFIG_VERSION_RE = re.compile(r'^version\s+(\d+\.\d+\(\d+[a-z]?\))', re.M)


def config_facts(text):
    """A small set of facts from the pasted configuration (None when the text holds no configuration)."""
    text = (text or '').replace('\r\n', '\n').replace('\r', '\n')   # files saved on Windows have CRLF
    feats = {f.strip().lower() for f in FEATURE_RE.findall(text)}
    feats |= {f.strip().lower().replace('_', '-') for f in SHOW_FEATURE_RE.findall(text)}
    # 'show feature' names differ from the config keywords for a few features
    alias = {'nxapi': 'nxapi', 'bash-shell': 'bash-shell', 'sftp-server': 'sftp-server', 'mpls-oam': 'mpls oam'}
    feats |= {alias[f] for f in list(feats) if f in alias}
    if re.search(r'^\s*nv overlay evpn\s*$', text, re.M):
        feats.add('nv overlay evpn')
    has_vty = bool(re.search(r'^line vty\s*$', text, re.M))
    if not feats and not has_vty:
        return None
    vty = re.search(r'^line vty\s*\n((?:[ \t]+.*\n?)*)', text, re.M)
    l3vni_gaps = l3vni_without_vlan(text)
    return {
        'features': feats,
        'version': (CONFIG_VERSION_RE.search(text) or [None, ''])[1],
        'cdp_off': bool(re.search(r'^no cdp enable\s*$', text, re.M)),
        'ipv6_address': bool(re.search(r'^\s+ipv6 address\s', text, re.M)),
        'ipv6_dhcp_relay_off': bool(re.search(r'^no ipv6 dhcp relay\s*$', text, re.M)),
        'mpls': any(f.startswith('mpls') for f in feats) or bool(re.search(r'^\s+mpls ip\s*$', text, re.M)),
        'isis': 'isis' in feats,
        'bash': 'bash-shell' in feats or bool(re.search(r'shelltype\s+bash', text)),
        'directed_request': bool(re.search(r'^\s*(tacacs|radius)-server directed-request', text, re.M)),
        'snooping': bool(re.search(r'^\s*(ipv6 snooping|ipv6 nd raguard|ipv6 dhcp guard|device-tracking)', text, re.M)),
        'vty_seen': has_vty,
        'vty_acl': bool(vty and re.search(r'access-class\s+\S+\s+in', vty.group(1))),
        'no_password_strength': bool(re.search(r'^no password strength-check\s*$', text, re.M)),
        'telnet': 'telnet' in feats,
        'l3vni_gaps': l3vni_gaps,
        'hardening': hardening_facts(text),
    }


def one_edit(a, b):
    """True when a and b differ by one inserted, deleted or changed character."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b)) == 1
    short, long_ = sorted((a, b), key=len)
    return any(long_[:i] + long_[i + 1:] == short for i in range(len(long_)))


IF_BLOCK_RE = re.compile(r'^interface (\S+)[ \t]*\n((?:[ \t]+.*\n?)*)', re.M)


def hardening_facts(text):
    """Facts for the hardening checks (Cisco Guide to Securing NX-OS Software Devices; NX-OS Security Primer 2025)."""
    has = lambda rx: bool(re.search(rx, text, re.M))
    communities = set(re.findall(r'^snmp-server community (\S+)', text, re.M))
    with_acl = set(re.findall(r'^snmp-server community (\S+)\b.*\buse-(?:ipv4)?acl\b', text, re.M))
    keys = re.findall(r'^ssh key (rsa|dsa|ecdsa)\s*(\d*)', text, re.M)
    l3_redirects = []
    for name, body in IF_BLOCK_RE.findall(text):
        if name.lower().startswith(('mgmt', 'loopback', 'nve', 'tunnel')):
            continue
        if re.search(r'^\s+ip address \d', body, re.M) and not re.search(r'^\s+no ip redirects', body, re.M) \
                and not re.search(r'^\s+shutdown\s*$', body, re.M):
            l3_redirects.append(name)
    nve = re.search(r'^interface nve\d+[ \t]*\n((?:[ \t]+.*\n?)*)', text, re.M)
    l2_vnis = re.findall(r'^\s+member vni (\d+)\s*$', nve.group(1), re.M) if nve else []
    segments = set(re.findall(r'^\s+vn-segment (\d+)', text, re.M))
    return {
        'snmp_no_acl': sorted(communities - with_acl),
        'snmp_used': bool(communities) or has(r'^snmp-server user \S'),
        'snmp_enforce_priv': has(r'^snmp-server globalEnforcePriv'),
        'ntp_servers': has(r'^ntp server \S'),
        'ntp_auth': has(r'^ntp authenticate\s*$'),
        'logging_server': has(r'^logging server \S'),
        'aaa_remote': has(r'^aaa group server (?:tacacs\+|radius) ') or has(r'^(?:tacacs|radius)-server host '),
        'aaa_accounting': has(r'^aaa accounting default '),
        'aaa_fallback_none': has(r'^aaa authentication login \S+.*\bnone\s*$'),
        'copp': has(r'^copp profile (?:strict|moderate|lenient|dense)') or has(r'^control-plane\s*$'),
        'weak_ssh_key': [f'{t} {n}'.strip() for t, n in keys if t == 'dsa' or (t == 'rsa' and n and int(n) < 2048)],
        'l3_redirects': l3_redirects,
        'nve_l2_without_vlan': [v for v in l2_vnis if v not in segments],
    }


def l3vni_without_vlan(text):
    """VRFs whose L3VNI ('vni N' under 'vrf context') no VLAN maps to with 'vn-segment N'."""
    vlan_of = {sg: vl for vl, sg in re.findall(r'^vlan (\d+)\s*\n(?:[ \t]+.*\n)*?[ \t]+vn-segment (\d+)', text, re.M)}
    seg = set(vlan_of)
    vrfs = re.findall(r'^vrf context (\S+)\s*\n[ \t]+vni (\d+)\s*$', text, re.M)
    used = {v for _, v in vrfs}
    gaps = []
    for name, vni in vrfs:
        if vni not in seg:
            near = sorted(s for s in seg - used if one_edit(s, vni))   # a segment no VRF uses: likely the typo
            gaps.append({'vrf': name, 'vni': vni, 'similar_vn_segment': [(vlan_of[n], n) for n in near[:1]]})
    return gaps


# ---------- rules: advisory id prefix -> what it needs ----------
def _feature(name, label, mitigation=''):
    def rule(f):
        if name in f['features']:
            return 'applies', f"'feature {label}' is configured.", mitigation
        return 'not_applicable', f"'feature {label}' is not configured.", ''
    return rule


def _always(why):
    return lambda f: ('upgrade_only', why, '')


def _not_platform(why):
    return lambda f: ('not_applicable', why, '')


def _cdp(f):
    if f['cdp_off']:
        return 'not_applicable', "CDP is disabled globally ('no cdp enable').", ''
    return ('applies', 'CDP is enabled by default and is not disabled globally.',
            "Until the upgrade: 'no cdp enable' on interfaces where CDP is not needed (firewalls, servers).")


def _dhcp6(f):
    if 'dhcp' not in f['features']:
        return 'not_applicable', "'feature dhcp' is not configured.", ''
    if f['ipv6_dhcp_relay_off']:
        return 'not_applicable', "'feature dhcp' is on, but 'no ipv6 dhcp relay' is configured.", ''
    if not f['ipv6_address']:
        return 'not_applicable', "'feature dhcp' is on, but no interface has an IPv6 address.", ''
    return ('applies', "'feature dhcp' turns the DHCPv6 relay on, and interfaces have IPv6 addresses.",
            "Until the upgrade: 'no ipv6 dhcp relay' if the DHCPv6 relay is not used.")


def _mpls(f):
    if f['mpls']:
        return 'applies', 'MPLS is configured.', ''
    return 'not_applicable', 'MPLS is not configured.', ''


def _bash(f):
    if f['bash']:
        return ('applies', "'feature bash-shell' is configured (needs a login with admin rights).",
                "Until the upgrade: 'no feature bash-shell' if nobody uses the Bash shell.")
    return 'not_applicable', "'feature bash-shell' is not configured.", ''


def _remoteauth(f):
    if f['directed_request']:
        return 'applies', "'tacacs-server directed-request' or 'radius-server directed-request' is configured.", \
               "Until the upgrade: remove 'directed-request' if users do not log in as user@server."
    return 'not_applicable', "'directed-request' is not configured for TACACS+ or RADIUS.", ''


def _sisf(f):
    if f['snooping']:
        return 'applies', 'IPv6 snooping / device tracking (SISF) is configured.', ''
    return ('not_applicable', "No IPv6 snooping or device-tracking policy in the configuration "
            "(confirm with 'show ipv6 snooping policies').", '')


def _model_only(pid):
    def rule(f, model=''):
        if model and model.upper().startswith(pid):
            return 'applies', f'Only {pid} is affected, and this is the switch model.', ''
        return 'not_applicable', f'Only {pid} is affected in this release train.', ''
    return rule


def _models(pids, label):
    """Affects only some models. Unknown model -> check (the configuration does not show the hardware)."""
    def rule(f, model=''):
        if model:
            if any(model.upper().startswith(p) for p in pids):
                return 'applies', f'{label}: this model is one of them.', ''
            return 'not_applicable', f'{label}; this model is not one of them.', ''
        return 'check', f"{label} ({', '.join(pids)}). Choose the model or check 'show module'.", ''
    return rule


def _bgp_iefab(f):
    if 'bgp' in f['features']:
        return ('applies', "'feature bgp' is configured; the affected BGP check (enforce-first-as) is on by default "
                "and does not show in the configuration.",
                "See the advisory's workarounds (handling of BGP path attribute 128); turning enforce-first-as off "
                "has its own security trade-off.")
    return 'not_applicable', "'feature bgp' is not configured.", ''


def _python(f):
    return ('check', 'Needs a user with rights to run Python on the switch; the configuration does not show '
            'TACACS+ roles.', 'Check which roles may run Python (dev-ops or custom roles).')


RULES = {
    'cisco-sa-napi-rce': _feature('nxapi', 'nxapi'),
    'cisco-sa-moam-rce': _feature('mpls oam', 'mpls oam'),
    'cisco-sa-ngoam-rce': _feature('ngoam', 'ngoam'),
    'cisco-sa-n39k-isis-dos': _feature('isis', 'isis'),
    'cisco-sa-nxospc-pim6': _feature('pim6', 'pim6'),
    'cisco-sa-sisf-dos': _sisf,
    'cisco-sa-nxos-dhcp6-relay-dos': _dhcp6,
    'cisco-sa-nxos-ebgp-dos': _not_platform('Only Nexus 9500 R-series line cards and fabric modules are affected.'),
    'cisco-sa-nxos-ether-dos': _not_platform('Only Nexus 9500 R-series line cards and fabric modules are affected.'),
    'cisco-sa-ipv6-mpls-dos': _mpls,
    'cisco-sa-nxos-sftp': _feature('sftp-server', 'sftp-server'),
    'cisco-sa-nxos-remoteauth-dos': _remoteauth,
    'cisco-sa-nxos-bshacepe': _bash,
    'cisco-sa-nxos-cmd-injection-xD9OhyOP': _model_only('N9K-C92348GC-X'),
    'cisco-sa-nxos-cdp-dos-ce': _cdp,
    'cisco-sa-nxos-lldp-dos': _feature('lldp', 'lldp',
                                       "Until the upgrade: 'no lldp receive' on interfaces where LLDP is not needed."),
    'cisco-sa-nxos-nscpdos': _always('Any configuration (control plane traffic).'),
    'cisco-sa-n3kn9k-healthdos': _always('Nexus 9200/9300/9400 in standalone NX-OS mode, any configuration.'),
    'cisco-sa-nxos-image-sig-bypas': _always('Any configuration; needs physical access or admin rights.'),
    'cisco-sa-nxos-cmdinj-qhNze5Ss': _always('Any configuration; needs a login on the switch.'),
    'cisco-sa-nxos-infodis': _always('Any configuration; needs a login on the switch.'),
    'cisco-sa-nxos-ici': _always('Any configuration; needs admin rights.'),
    'cisco-sa-nxos-cmdinj-Lq6jsZhH': _always('Any configuration; needs a login on the switch.'),
    'cisco-sa-nxos-cli-cmdinject': _always('Any configuration; needs a login on the switch.'),
    'cisco-sa-n9k-s1-rce': _models(('N9324C-SE1U', 'N9348Y2C6D-SE1U', 'N9364E-SG2', 'N9396T12C-SE1', 'N9348Y12C-SE1',
                                    'N9396Y12C-SE1', 'N9336C-SE1', 'N9K-C9804', 'N9K-C9808'),
                                   'Only Nexus 9000 models with a Silicon One ASIC are affected'),
    'cisco-sa-bgp-iefab': _bgp_iefab,
    'cisco-sa-nginx-nov-2026': _always('Standalone NX-OS; the advisory names no feature or configuration that must be on.'),
    'cisco-sa-nxos-mppe': _python,
    'cisco-sa-nxos-psbe-ce': _python,
}


def rule_for(adv_id):
    for prefix, rule in RULES.items():
        if adv_id.startswith(prefix):
            return rule
    return None


def judge(adv, facts, model=''):
    """(status, reason, mitigation) for one advisory and one configuration (facts may be None)."""
    rule = rule_for(adv.get('id', ''))
    if rule is None:
        return 'check', 'No rule for this advisory yet: read its "Vulnerable Products" section.', ''
    if rule.__code__.co_argcount == 2:          # platform rules look at the model, not the configuration
        return rule(facts, model)
    if facts is None:
        st, why, _ = rule({'features': set(), 'cdp_off': False, 'ipv6_address': False, 'ipv6_dhcp_relay_off': False,
                           'mpls': False, 'bash': False, 'directed_request': False, 'snooping': False})
        if st in ('upgrade_only', 'check') or why.startswith('Only'):
            return st, why, ''
        return 'check', 'Depends on the configuration: paste show running-config or show feature.', ''
    return rule(facts)


# ---------- the report ----------
STATUS_ORDER = {'applies': 0, 'upgrade_only': 1, 'check': 2, 'not_applicable': 3}
SIR_ORDER = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Informational': 4}


def closed_by(adv, target, psirt):
    """True / False / None (unknown) - is the advisory fixed in the target release?"""
    if not target:
        return None
    listed = (psirt.get('versions') or {}).get(target)
    if listed is not None:
        return adv['id'] not in {a['id'] for a in listed}
    tk = vkey(target)
    same = [f for f in adv.get('first_fixed') or [] if train(f) == train(target)]
    if tk and same:
        return vkey(same[0]) <= tk
    return None


def hygiene(facts):
    out = []
    if facts.get('vty_seen') and not facts.get('vty_acl'):
        out.append("'line vty' has no 'access-class ... in': SSH is open to every address that can reach the switch.")
    if facts.get('no_password_strength'):
        out.append("'no password strength-check' is configured: weak local passwords are accepted.")
    if facts.get('telnet'):
        out.append("'feature telnet' is enabled: passwords cross the network in clear text.")
    for g in facts.get('l3vni_gaps') or []:
        s = (f" (VLAN {g['similar_vn_segment'][0][0]} has 'vn-segment {g['similar_vn_segment'][0][1]}': a typo?)"
             if g['similar_vn_segment'] else '')
        out.append(f"VRF {g['vrf']} uses L3VNI {g['vni']}, but no VLAN has 'vn-segment {g['vni']}'{s}: "
                   f"the L3VNI of this VRF is probably down. Check 'show nve vni {g['vni']}'.")
    h = facts.get('hardening') or {}
    few = lambda xs: ', '.join(xs[:6]) + (f' and {len(xs) - 6} more' if len(xs) > 6 else '')
    if h.get('snmp_no_acl'):
        out.append(f"SNMP community {few(h['snmp_no_acl'])} has no 'use-ipv4acl': any address can poll the switch "
                   "with it. Prefer SNMPv3; otherwise limit the community with an ACL.")
    if h.get('snmp_used') and not h.get('snmp_enforce_priv'):
        out.append("SNMP messages are not forced to be encrypted: 'snmp-server globalEnforcePriv' is not configured.")
    if h.get('ntp_servers') and not h.get('ntp_auth'):
        out.append("NTP is used without authentication ('ntp authenticate' with a trusted key is not configured): "
                   "a forged time source can shift the clock and the log timestamps.")
    if not h.get('logging_server') and facts.get('features'):
        out.append("No 'logging server': logs are kept only on the switch, in a log file of limited size.")
    if h.get('aaa_remote') and not h.get('aaa_accounting'):
        out.append("TACACS+/RADIUS is configured but 'aaa accounting default' is not: commands are not recorded centrally.")
    if h.get('aaa_fallback_none'):
        out.append("'aaa authentication login … none': if the AAA servers are unreachable, logins need no password.")
    if facts.get('features') and not h.get('copp'):
        out.append("No CoPP profile in the configuration ('copp profile strict' or a control-plane policy): "
                   "check 'show copp status'.")
    if h.get('weak_ssh_key'):
        out.append(f"Weak SSH key ({few(h['weak_ssh_key'])}): use 'ssh key rsa 2048' or longer.")
    if h.get('l3_redirects'):
        out.append(f"ICMP redirects are on (no 'no ip redirects') on {len(h['l3_redirects'])} L3 interface(s): "
                   f"{few(h['l3_redirects'])}.")
    if h.get('nve_l2_without_vlan'):
        out.append(f"{len(h['nve_l2_without_vlan'])} L2 VNI(s) under 'interface nve' have no VLAN with that "
                   f"'vn-segment' ({few(h['nve_l2_without_vlan'])}): leftovers from removed VLANs, or VLANs missing here.")
    return out


def upgrade_report(psirt, version, target='', config_text='', model=''):
    facts = config_facts(config_text)
    if facts and facts.get('version') and not version:
        version = facts['version']
    note_ver = ''
    if facts and facts.get('version') and version and facts['version'] != version:
        note_ver = f"The configuration says 'version {facts['version']}', but the selected version is {version}."
    base = {'mode': 'upgrade', 'version': version or None, 'target': target or None, 'config_seen': facts is not None,
            'fetched': (psirt or {}).get('fetched')}
    advs = ((psirt or {}).get('versions') or {}).get(version)
    if advs is None:
        err = ((psirt or {}).get('errors') or {}).get(version, '')
        base.update(items=[], counts={}, available=False, total=0, relevant=0, remaining_after_target=[], new_in_target=[],
                    unknown_after_target=[], notes=[n for n in [note_ver] if n],
                    note=('Cisco Software Checker has no data for this NX-OS version.' if '406' in err
                          else 'Security advisories were not fetched for this version.'))
        base['hygiene'] = hygiene(facts) if facts else []
        return base
    items = []
    for a in advs:
        st, why, mit = judge(a, facts, model)
        items.append({'id': a['id'], 'title': a.get('title'), 'sir': a.get('sir'), 'cvss': a.get('cvss'),
                      'url': a.get('url'), 'first_fixed': a.get('first_fixed') or [], 'status': st,
                      'reason': why, 'mitigation': mit, 'closed_by_target': closed_by(a, target, psirt)})
    items.sort(key=lambda i: (STATUS_ORDER[i['status']], SIR_ORDER.get(i['sir'], 9)))
    counts = {s: sum(i['status'] == s for i in items) for s in STATUS_ORDER}
    relevant = [i for i in items if i['status'] != 'not_applicable']
    remain = [i['id'] for i in relevant if i['closed_by_target'] is False]
    unknown = [i['id'] for i in relevant if i['closed_by_target'] is None]
    new = []                                    # listed for the target but not for the current version
    cur_ids = {a['id'] for a in advs}
    for a in ((psirt or {}).get('versions') or {}).get(target) or []:
        if a['id'] in cur_ids:
            continue
        st, why, mit = judge(a, facts, model)
        if st != 'not_applicable':
            new.append({'id': a['id'], 'title': a.get('title'), 'sir': a.get('sir'), 'cvss': a.get('cvss'),
                        'url': a.get('url'), 'first_fixed': a.get('first_fixed') or [], 'status': st,
                        'reason': why, 'mitigation': mit, 'closed_by_target': False})
    new.sort(key=lambda i: (SIR_ORDER.get(i['sir'], 9), STATUS_ORDER[i['status']]))
    notes = [n for n in [note_ver] if n]
    if facts is None:
        notes.append('No configuration in the text: advisories that depend on a feature are marked "check". '
                     'Paste show running-config or show feature to sort them.')
    base.update(available=True, items=items, counts=counts, total=len(items),
                relevant=len(relevant), remaining_after_target=remain,
                unknown_after_target=unknown if target else [], new_in_target=new,
                hygiene=hygiene(facts) if facts else [], notes=notes,
                note='Rules come from the "Vulnerable Products" section of each advisory. Check the advisory '
                     'before acting; only feature and a few global lines of the configuration are read.')
    return base


# ---------- draft rules for advisories that have none yet (used by scripts/draft_advisory_rules.py) ----------
INLINE_TAG_RE = re.compile(r'</?(?:span|b|strong|i|em|code|font|a|u|sup|sub)\b[^>]*>', re.I)
TAG_RE = re.compile(r'<[^>]+>')
PLATFORM_CMD_RE = re.compile(r'^show (?:module|inventory|version|hardware)\b', re.I)
PROTO_CMD_RE = re.compile(r'^show (?:ip |ipv6 )?(bgp|ospf|ospfv3|isis|pim|pim6|lldp|cdp|nxapi|vpc|lacp|bfd|nv overlay|'
                          r'evpn|mpls|sftp-server|bash-shell|dhcp|telnet|ssh)\b', re.I)
CMD_RE = re.compile(r'^\s*\S*#[ \t\xa0]*\n?[ \t\xa0]*(show [^\n]+?)\s*$', re.M)
FEATURE_CMD_RE = re.compile(r'^show feature\s*\|\s*(?:include|inc|i)\s+(\S+)', re.I)
RUNCFG_CMD_RE = re.compile(r'^show running-config(?:\s+\S+)*\s*\|\s*(?:include|inc|i|section)\s+(.+)$', re.I)


def advisory_text(html):
    """Plain text of an advisory page: tags removed, entities for the CLI examples decoded."""
    import html as htmllib
    html = re.sub(r'<br\s*/?>', '\n', html, flags=re.I)
    text = TAG_RE.sub('\n', INLINE_TAG_RE.sub('', html))     # 'switch#<span>show x</span>' stays one line
    return re.sub(r'\n\s*\n+', '\n', htmllib.unescape(text))


def vulnerable_section(text):
    """The part of the advisory between 'Vulnerable Products' and 'Products Confirmed Not Vulnerable'."""
    m = re.search(r'Vulnerable Products(.*?)(Products Confirmed Not Vulnerable|Workarounds|Fixed Software)', text, re.S)
    return m.group(1) if m else ''


def draft_rule(text):
    """A draft rule from advisory text: (kind, detail, commands). A person checks it before it goes into RULES.

    kind: 'feature'  - the advisory checks a feature with 'show feature | include X' (detail = X)
          'config'   - it checks the running-config (detail = what it greps for)
          'always'   - it says the configuration does not matter
          'platform' - it only checks the hardware ('show module'): list the affected PIDs with _models()
          'unknown'  - nothing recognised: read the advisory
    """
    sec = vulnerable_section(text) or text
    cmds = list(dict.fromkeys(c.strip() for c in CMD_RE.findall(sec)))
    for c in cmds:
        m = FEATURE_CMD_RE.match(c)
        if m:
            return 'feature', m.group(1), cmds
    for c in cmds:
        m = RUNCFG_CMD_RE.match(c)
        if m:
            return 'config', m.group(1).strip().strip('"'), cmds
    for c in cmds:
        m = PROTO_CMD_RE.match(c)
        if m:
            return 'feature', m.group(1).lower().replace(' ', '-'), cmds
    if re.search(r'regardless of (?:the )?(?:device |software )?configuration', sec, re.I):
        return 'always', '', cmds
    if any(PLATFORM_CMD_RE.match(c) for c in cmds):
        return 'platform', '', cmds
    return 'unknown', '', cmds


def draft_rule_code(adv_id, kind, detail):
    """Python line to paste into RULES (the advisory id prefix without its random suffix)."""
    prefix = re.sub(r'-[A-Za-z0-9]{8}$', '', adv_id)
    if kind == 'feature':
        name = detail.replace('_', '-').lower()
        return f"    '{prefix}': _feature('{name}', '{name}'),"
    if kind == 'always':
        return f"    '{prefix}': _always('Any configuration.'),"
    if kind == 'platform':
        return f"    '{prefix}': _models(('PID-1', 'PID-2'), 'Only <these models> are affected'),   # PIDs from the advisory"
    if kind == 'config':
        return (f"    # '{prefix}': needs a rule that looks for {detail!r} in the running-config "
                f"(add a fact in config_facts first)")
    return f"    # '{prefix}': read the advisory and write the rule by hand"
