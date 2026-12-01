import contextlib
import io
import os
import tempfile
import unittest
from unittest.mock import patch
import modules.module1_detect as module


class KnownJitterPolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        with patch.object(module, 'LOG_DIR', self.tmp.name), contextlib.redirect_stdout(io.StringIO()):
            self.detector = module.Module1Detector()
        self.addCleanup(self.detector._log_file.close)

    def check(self, host, packets, ips, ports):
        with contextlib.redirect_stdout(io.StringIO()):
            return self.detector.check(host, {'packets': packets, 'dst_ips': set(ips),
                                               'dst_ports': set(ports)}, False, 1.0)

    def test_all_known_jitter_devices_skip_only_normal_features(self):
        for host, ips in module.NORMAL_JITTER_TARGETS.items():
            with self.subTest(host=host):
                self.detector.baseline_stats[host]['dst_ips'] = {'mean': 1, 'sd': 0}
                self.detector.baseline_stats[host]['dst_ports'] = {'mean': 1, 'sd': 0}
                result = self.check(host, 0, ips, {5005, 5006})
                self.assertEqual(result['events'], [])

    def test_unknown_values_still_require_statistical_breach(self):
        self.detector.baseline_stats['h4']['dst_ips'] = {'mean': 3, 'sd': 0}
        self.detector.baseline_stats['h4']['dst_ports'] = {'mean': 1, 'sd': 0}
        result = self.check('h4', 0, module.NORMAL_JITTER_TARGETS['h4'] | {'10.0.0.100'}, {5005, 6000})
        self.assertEqual({event['reason'] for event in result['events']}, {'LATERAL_MOVEMENT', 'PORT_SCAN'})
        self.check('h4', 0, set(), set())
        one_unknown = self.check('h4', 0, {'10.0.0.100'}, {6000})
        self.assertEqual(one_unknown['events'], [])

    def test_packet_burst_is_not_suppressed_by_normal_ports(self):
        result = self.check('h5', 1000, {'10.0.0.6'}, {5005, 5006})
        self.assertIn('PACKET_BURST', [event['reason'] for event in result['events']])
        self.assertNotIn('PORT_SCAN', [event['reason'] for event in result['events']])

    def test_non_jitter_hosts_remain_statistical(self):
        self.detector.baseline_stats['h1']['dst_ports'] = {'mean': 1, 'sd': 0}
        result = self.check('h1', 0, set(), {5005, 5006})
        self.assertEqual([event['reason'] for event in result['events']], ['PORT_SCAN'])


if __name__ == '__main__':
    unittest.main()
