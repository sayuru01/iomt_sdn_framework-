"""Save clean host flows and restore a verified snapshot on demand.

Run the snapshot only after the topology is stable and before traffic simulators
start. Restore is limited to explicit host-specific IP flows.
"""

import hashlib
import json
from collections import Counter
from pathlib import Path
import re
import subprocess


BACKUP_DIR = Path(__file__).resolve().parent.parent / "backups"
HOST_IPS = {f"h{i}": f"10.0.0.{i}" for i in range(1, 10)}
ACCESS_DPID = {
    "h1": 1, "h2": 1, "h3": 1,
    "h4": 2, "h5": 2, "h6": 2,
    "h7": 3, "h8": 3, "h9": 3,
}
# These dump-only counters and timing fields cannot be replayed by add-flow.
_DUMP_ONLY = {"duration", "n_packets", "n_bytes", "idle_age", "hard_age"}
_NOT_MATCH_FIELDS = _DUMP_ONLY | {"cookie", "idle_timeout", "hard_timeout", "importance"}


def _hash_data(data):
    """Use the same deterministic JSON representation for saving and checking."""
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def _run_ofctl(*args):
    return subprocess.run(
        ["ovs-ofctl", "-O", "OpenFlow13", *args],
        check=True, capture_output=True, text=True,
    ).stdout


def _host_rules(dump, ip):
    """Extract replayable rules with this exact IPv4 source or destination."""
    ip_field = re.compile(r"(?:^|,)(?:nw_src|nw_dst|ipv4_src|ipv4_dst)=" + re.escape(ip) + r"(?=,|\s|$)")
    rules = []
    for line in dump.splitlines():
        if " actions=" not in line:
            continue
        match_part, actions = line.strip().split(" actions=", 1)
        if not ip_field.search(match_part):
            continue
        fields = [field.strip() for field in match_part.split(",")]
        fields = [field for field in fields if field.split("=", 1)[0] not in _DUMP_ONLY]
        rules.append(",".join(fields) + ",actions=" + actions)
    return rules


def _dump_rules(dump):
    """Remove volatile counters from all rules while retaining matches/actions."""
    rules = []
    for line in dump.splitlines():
        if ' actions=' not in line:
            continue
        match, actions = line.strip().split(' actions=', 1)
        fields = [field.strip() for field in match.split(',')]
        fields = [field for field in fields if field.split('=', 1)[0] not in _DUMP_ONLY]
        rules.append(','.join(fields) + ',actions=' + actions)
    return rules


def _rule_matches_host(rule, ip):
    match = rule.partition(',actions=')[0]
    return bool(re.search(r'(?:^|,)(?:nw_src|nw_dst|ipv4_src|ipv4_dst)='
                          + re.escape(ip) + r'(?=,|$)', match))


def _is_drop(rule):
    return rule.partition(',actions=')[2].strip().lower() in ('', 'drop')


def _strict_selector(rule):
    """Build an exact table/priority/match selector; actions are not selectors."""
    match, separator, _actions = rule.partition(',actions=')
    if not separator:
        raise ValueError('Flow rule has no actions field')
    fields = [field.strip() for field in match.split(',') if field.strip()]
    fields = [field for field in fields if field.split('=', 1)[0] not in _NOT_MATCH_FIELDS]
    if not any(f.startswith('table=') for f in fields) or not any(f.startswith('priority=') for f in fields):
        raise ValueError('Flow rule must include explicit table and priority')
    return ','.join(fields)


def _identity(rule):
    return tuple(sorted(_strict_selector(rule).split(',')))


def take_snapshot():
    """Capture h1–h9 after pingall succeeds, before simulators start."""
    # Read every switch before writing any backup, so a failed dump aborts early.
    dumps = {dpid: _run_ofctl("dump-flows", f"s{dpid}") for dpid in sorted(set(ACCESS_DPID.values()))}
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    manifest = {}
    for host, ip in HOST_IPS.items():
        dpid = ACCESS_DPID[host]
        data = {"host": host, "ip": ip, "dpid": dpid, "flow_rules": _host_rules(dumps[dpid], ip)}
        digest = _hash_data(data)
        manifest[host] = digest
        (BACKUP_DIR / f"{host}_clean.json").write_text(
            json.dumps({**data, "hash": digest}, indent=2) + "\n", encoding="utf-8"
        )
        print(f"[+] {host}: saved {len(data['flow_rules'])} flow rule(s)")
    (BACKUP_DIR / "manifest_hashes.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    print(f"[+] Snapshots saved in {BACKUP_DIR}")


def verify_and_restore(host_id, source_class=None):
    """Restore explicit host-IP forwarding flows; leave DROP/shared rules intact."""
    if source_class in ('external', 'external_unauthorized') or host_id == 'h10':
        print('[!] No backup exists for external sources')
        return False
    if host_id not in HOST_IPS:
        print(f'[!] Unknown internal host or source classification: {host_id}')
        return False
    backup_path = BACKUP_DIR / f"{host_id}_clean.json"
    if not backup_path.is_file():
        print(f'[!] Backup missing for internal host {host_id}')
        return False
    try:
        backup = json.loads(backup_path.read_text(encoding="utf-8"))
        stored_hash = backup.pop("hash")
        valid = (
            stored_hash == _hash_data(backup)
            and backup.get("host") == host_id
            and backup.get("ip") == HOST_IPS[host_id]
            and backup.get("dpid") == ACCESS_DPID[host_id]
            and isinstance(backup.get("flow_rules"), list)
            and all(isinstance(rule, str) for rule in backup["flow_rules"])
        )
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        valid = False
    if not valid:
        print("[!] Backup integrity check FAILED for " + host_id)
        return False

    switch = f"s{backup['dpid']}"
    modified = False
    try:
        backup_rules = backup['flow_rules']
        if not backup_rules or any(not _rule_matches_host(rule, backup['ip']) or _is_drop(rule)
                                   for rule in backup_rules):
            raise ValueError('Backup must contain only explicit host-IP forwarding rules')
        backup_ids = [_identity(rule) for rule in backup_rules]
        if len(set(backup_ids)) != len(backup_ids):
            raise ValueError('Backup contains duplicate strict flow identities')

        before = _dump_rules(_run_ofctl('dump-flows', switch))
        selected = [rule for rule in before if _rule_matches_host(rule, backup['ip']) and not _is_drop(rule)]
        preserved = [rule for rule in before if rule not in selected]
        selected_ids = {_identity(rule) for rule in selected}
        if len(selected_ids) != len(selected):
            raise ValueError('Current flows contain duplicate strict flow identities')
        if set(backup_ids) & {_identity(rule) for rule in preserved}:
            raise ValueError('Backup would overwrite a preserved rule, including a DROP rule')

        for rule in selected:
            modified = True
            _run_ofctl('--strict', 'del-flows', switch, _strict_selector(rule))
        after_delete = _dump_rules(_run_ofctl('dump-flows', switch))
        if selected_ids & {_identity(rule) for rule in after_delete}:
            raise ValueError('Selected host flows remain after deletion')
        if Counter(preserved) - Counter(after_delete):
            raise ValueError('A preserved flow changed during deletion')

        for rule, identity in zip(backup_rules, backup_ids):
            current = _dump_rules(_run_ofctl('dump-flows', switch))
            if identity in {_identity(item) for item in current}:
                raise ValueError('A flow appeared that would be overwritten during restore')
            modified = True
            _run_ofctl('add-flow', switch, rule)
        after_restore = _dump_rules(_run_ofctl('dump-flows', switch))
        if Counter(preserved) + Counter(backup_rules) - Counter(after_restore):
            raise ValueError('Restored or preserved flows do not match the expected rules')
        ping = subprocess.run(["ping", "-c", "1", backup["ip"]], check=False, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        status = 'partial failure; switch state may have changed' if modified else 'aborted before changes'
        print(f'[!] Restore failed for {host_id} ({status}): {exc}')
        return False
    if ping.returncode != 0:
        print(f"[!] Flows restored for {host_id}, but ping failed")
        return False
    print(f"[+] Flows restored and ping succeeded for {host_id} ({backup['ip']})")
    return True


if __name__ == "__main__":
    take_snapshot()
