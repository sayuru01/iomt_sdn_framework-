import contextlib
import io
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import modules.module1_detect as detection
import ryu_controller_final as controller


class DetectionWindowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        with patch.object(detection, 'LOG_DIR', self.temp.name), contextlib.redirect_stdout(io.StringIO()):
            self.detector = detection.Module1Detector()
        self.addCleanup(self.detector._log_file.close)
        self.app = object.__new__(controller.IoMTController)
        self.app._detection_windows = {}

    def sample(self, host, packets, ips=(), ports=()):
        return self.app._detection_sample(1, host, {'packets': packets, 'dst_ips': set(ips),
                                                   'dst_ports': set(ports)}, 0.1, bool(packets), 'internal_known')

    def test_normal_short_poll_aggregates_without_false_burst(self):
        for index in range(10):
            sample, elapsed, observed = self.sample('h1', int(index == 0), ('10.0.0.9',) if index == 0 else (), (5005,) if index == 0 else ())
            if sample is not None:
                break
        self.assertIsNotNone(sample)
        self.assertGreaterEqual(elapsed, controller.DETECTION_MIN_WINDOW_SECONDS)
        result = self.detector.check('h1', sample, False, elapsed)
        self.assertEqual(result['events'], [])
        self.assertEqual(sample['packets'], 1)
        self.assertTrue(observed)

    def test_attack_count_and_distinct_features_aggregate(self):
        for index in range(10):
            sample, elapsed, observed = self.sample('h1', 5, ('10.0.0.8' if index % 2 else '10.0.0.9',), (5005 + index % 2,))
            if sample is not None:
                break
        with contextlib.redirect_stdout(io.StringIO()):
            first = self.detector.check('h1', sample, False, elapsed)
            result = self.detector.check('h1', sample, False, elapsed)
        self.assertNotIn('PACKET_BURST', [e['reason'] for e in first['events']])
        self.assertIn('PACKET_BURST', [e['reason'] for e in result['events']])
        self.assertEqual(sample['dst_ips'], {'10.0.0.8', '10.0.0.9'})
        self.assertEqual(sample['dst_ports'], {5005, 5006})
        self.assertTrue(observed)

    def test_drop_flow_counters_excluded(self):
        app = self.app
        app._primed_datapaths = {1}
        app._packetin_counts = {}
        app._prev = {}
        app._external_prev = {}
        app._classify_and_log_source = lambda *args: 'internal_known'
        drop = SimpleNamespace(priority=controller.DROP_PRIORITY, match={'ipv4_src': '10.0.0.1', 'in_port': 1}, packet_count=675, byte_count=100, duration_sec=10, duration_nsec=0)
        normal = SimpleNamespace(priority=10, match={'ipv4_src': '10.0.0.1', 'ipv4_dst': '10.0.0.9', 'in_port': 1, 'ip_proto': 17, 'udp_dst': 5005}, packet_count=1, byte_count=100, duration_sec=10, duration_nsec=0)
        summary = app._summarize(1, [drop, normal])
        self.assertEqual(summary['h1']['packets'], 1)
        self.assertEqual(len(app._flow_observations), 1)
        self.assertEqual(app._flow_observations[0][-1], 'flow_counter')


if __name__ == '__main__':
    unittest.main()
