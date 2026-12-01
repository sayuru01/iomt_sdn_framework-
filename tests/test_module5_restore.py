import contextlib
import csv
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import modules.module5_backup as backup


class FakeOVS:
    def __init__(self, rules):
        self.rules = list(rules)
        self.calls = []
        self.fail_delete = False
        self.ignore_delete = False
        self.ignore_add = False

    def __call__(self, *args):
        self.calls.append(args)
        if args[0] == 'dump-flows':
            lines = ['OFPST_FLOW reply']
            for rule in self.rules:
                match, _, actions = rule.partition(',actions=')
                lines.append(' ' + match + ',duration=2.0s,n_packets=3,n_bytes=100 actions=' + actions)
            return '\n'.join(lines)
        if args[:2] == ('--strict', 'del-flows'):
            if self.fail_delete:
                raise subprocess.CalledProcessError(1, args)
            if not self.ignore_delete:
                identity = tuple(sorted(args[3].split(',')))
                self.rules = [rule for rule in self.rules if backup._identity(rule) != identity]
            return ''
        if args[0] == 'add-flow':
            if not self.ignore_add:
                rule = args[2]
                self.rules = [item for item in self.rules if backup._identity(item) != backup._identity(rule)]
                self.rules.append(rule)
            return ''
        raise AssertionError('Unexpected OVS command: ' + repr(args))


class RestoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir_patch = patch.object(backup, 'BACKUP_DIR', Path(self.tmp.name))
        self.dir_patch.start()
        self.outgoing = 'cookie=0x0,table=0,priority=10,ip,in_port=1,nw_src=10.0.0.1,nw_dst=10.0.0.2,actions=output:2'
        self.incoming = 'cookie=0x0,table=0,priority=10,ip,in_port=3,nw_src=10.0.0.3,nw_dst=10.0.0.1,actions=output:1'
        self.other = 'cookie=0x0,table=0,priority=10,ip,in_port=2,nw_src=10.0.0.2,nw_dst=10.0.0.3,actions=output:3'
        self.shared = 'cookie=0x0,table=0,priority=0,actions=CONTROLLER:65535'
        self.subnet = 'cookie=0x0,table=0,priority=4,ip,nw_src=10.0.0.0/24,actions=output:2'
        self.drop = 'cookie=0x0,table=0,priority=100,ip,nw_src=10.0.0.1,actions=drop'
        self.write_backup([self.outgoing, self.incoming])
        self.ovs = FakeOVS([self.outgoing.replace('output:2', 'output:9'),
                            self.incoming.replace('output:1', 'output:9'),
                            self.other, self.shared, self.subnet, self.drop])

    def tearDown(self):
        self.dir_patch.stop()
        self.tmp.cleanup()

    def write_backup(self, rules):
        data = {'host': 'h1', 'ip': '10.0.0.1', 'dpid': 1, 'flow_rules': rules}
        data['hash'] = backup._hash_data(data)
        (Path(self.tmp.name) / 'h1_clean.json').write_text(json.dumps(data))

    def restore(self, host='h1', **kwargs):
        output = io.StringIO()
        with patch.object(backup, '_run_ofctl', side_effect=self.ovs), patch.object(backup.subprocess, 'run', return_value=SimpleNamespace(returncode=0)), contextlib.redirect_stdout(output):
            result = backup.verify_and_restore(host, **kwargs)
        return result, output.getvalue()

    def test_strict_host_only_restore_preserves_other_shared_and_drop(self):
        ok, output = self.restore()
        self.assertTrue(ok, output)
        self.assertEqual(set(self.ovs.rules), {self.outgoing, self.incoming, self.other, self.shared, self.subnet, self.drop})
        deletes = [x for x in self.ovs.calls if x[:2] == ('--strict', 'del-flows')]
        self.assertEqual(len(deletes), 2)
        self.assertTrue(any('nw_src=10.0.0.1' in x[3] for x in deletes))
        self.assertTrue(any('nw_dst=10.0.0.1' in x[3] for x in deletes))
        self.assertTrue(all('priority=10' in x[3] and 'table=0' in x[3] for x in deletes))
        self.assertTrue(all('actions=' not in x[3] for x in deletes))

    def test_external_and_missing_internal_are_distinct(self):
        ok, output = self.restore('h10')
        self.assertFalse(ok)
        self.assertIn('No backup exists for external sources', output)
        ok, output = self.restore(None, source_class='external_unauthorized')
        self.assertFalse(ok)
        self.assertIn('No backup exists for external sources', output)
        ok, output = self.restore('h2')
        self.assertFalse(ok)
        self.assertIn('Backup missing for internal host h2', output)
        self.assertEqual(self.ovs.calls, [])

    def test_tamper_aborts_before_switch_commands(self):
        path = Path(self.tmp.name) / 'h1_clean.json'
        data = json.loads(path.read_text()); data['ip'] = '10.0.0.9'
        path.write_text(json.dumps(data))
        ok, output = self.restore()
        self.assertFalse(ok)
        self.assertIn('integrity check FAILED', output)
        self.assertEqual(self.ovs.calls, [])

    def test_command_failure_is_reported_as_possible_partial_failure(self):
        self.ovs.fail_delete = True
        ok, output = self.restore()
        self.assertFalse(ok)
        self.assertIn('partial failure', output)

    def test_delete_or_reinstall_not_reflected_in_dump_fails(self):
        self.ovs.ignore_delete = True
        ok, output = self.restore()
        self.assertFalse(ok)
        self.assertIn('remain after deletion', output)
        self.ovs.ignore_delete = False
        self.ovs.ignore_add = True
        ok, output = self.restore()
        self.assertFalse(ok)
        self.assertIn('Restored or preserved flows do not match', output)
        self.assertIn('partial failure', output)

    def test_drop_collision_aborts_before_deletion(self):
        self.ovs.rules[0] = self.outgoing.replace('actions=output:2', 'actions=drop')
        ok, output = self.restore()
        self.assertFalse(ok)
        self.assertIn('overwrite a preserved rule', output)
        self.assertFalse(any(x[:2] == ('--strict', 'del-flows') for x in self.ovs.calls))

    def test_empty_or_unrelated_backup_aborts_before_deletion(self):
        for rules in ([], [self.other]):
            self.write_backup(rules)
            ok, output = self.restore()
            self.assertFalse(ok)
            self.assertIn('aborted before changes', output)
            self.assertFalse(any(x[:2] == ('--strict', 'del-flows') for x in self.ovs.calls))


if __name__ == '__main__':
    unittest.main()
