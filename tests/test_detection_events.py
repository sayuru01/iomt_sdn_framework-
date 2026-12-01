import contextlib
import io
import tempfile
import unittest
from unittest.mock import patch

import modules.module1_detect as detection
from modules.detection_event import make_detection_event


class DetectionEventTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log_patch = patch.object(detection, 'LOG_DIR', self.tmp.name)
        self.log_patch.start()
        with patch.dict('os.environ', {'BASELINE_K': '3'}):
            self.detector = detection.Module1Detector()

    def tearDown(self):
        self.detector._log_file.close()
        self.log_patch.stop()
        self.tmp.cleanup()

    def test_normal_and_watch_have_no_events(self):
        normal = self.detector.check('h1', {'packets': 1, 'dst_ips': set(), 'dst_ports': set()}, False, 1.0)
        self.detector.check('h1', {'packets': 5, 'dst_ips': set(), 'dst_ports': set()}, False, 4.0)
        watch = self.detector.check('h1', {'packets': 5, 'dst_ips': set(), 'dst_ports': set()}, False, 4.0)
        self.assertEqual(normal, {'request_fast': False, 'events': []})
        self.assertEqual(watch, {'request_fast': True, 'events': []})

    def test_watch_requires_two_consecutive_windows_and_resets(self):
        def check(packets):
            return self.detector.check('h1', {'packets': packets, 'dst_ips': set(),
                                              'dst_ports': set()}, False, 4.0)
        self.assertFalse(check(5)['request_fast'])
        self.assertFalse(check(4)['request_fast'])
        self.assertFalse(check(5)['request_fast'])
        self.assertTrue(check(5)['request_fast'])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(check(12)['events'], [])
            self.assertIn('PACKET_BURST', [event['reason'] for event in check(12)['events']])

    def test_all_features_return_separate_events_with_optional_metadata(self):
        self.detector.baseline_stats['h3'] = {
            'packet_delta': {'packets_per_second_mean': 1, 'packets_per_second_sd': 0},
            'dst_ips': {'mean': 1, 'sd': 0},
            'dst_ports': {'mean': 1, 'sd': 0},
        }
        with contextlib.redirect_stdout(io.StringIO()):
            result = self.detector.check(
                'h3', {'packets': 2, 'dst_ips': {'10.0.0.8', '10.0.0.9'},
                       'dst_ports': {5005, 5006}}, False, 1.0,
                source_ip='10.0.0.1', target_ips=['10.0.0.8', '10.0.0.9'],
                switch_dpid=1,
            )
        self.assertFalse(result['request_fast'])
        self.assertEqual([e['reason'] for e in result['events']],
                         ['PACKET_BURST', 'LATERAL_MOVEMENT', 'PORT_SCAN'])
        for event in result['events']:
            self.assertEqual(event['source_ip'], '10.0.0.1')
            self.assertEqual(event['target_ips'], ['10.0.0.8', '10.0.0.9'])
            self.assertIsNone(event['ingress_port'])
            self.assertEqual(event['threshold'], 1)

    def test_missing_baseline_event_is_not_attack_and_is_deduplicated(self):
        args = ('h5', {}, False, None)
        kwargs = {'source_ip': '10.0.0.5', 'source_class': 'internal_missing_baseline'}
        result = self.detector.check(*args, **kwargs)
        self.assertEqual(result['events'][0]['reason'], 'BASELINE_MISSING')
        self.assertEqual(result['events'][0]['source_class'], 'internal_missing_baseline')
        self.assertIsNone(result['events'][0]['observed_value'])
        self.assertEqual(self.detector.alerts, [])
        self.assertEqual(self.detector.check(*args, **kwargs)['events'], [])

    def test_external_policy_uses_same_factory_and_ignores_zero_packets(self):
        event = make_detection_event(source_ip='198.51.100.9', host_id=None,
                                     target_ips=None, source_class='external',
                                     reason='UNAUTHORIZED_EXTERNAL', timestamp=123.0)
        self.assertIsNone(event['host_id'])
        self.assertEqual(event['target_ips'], [])
        self.assertIsNone(event['switch_dpid'])
        result = self.detector.check(None, {'packets': 0}, False, 1.0,
                                     source_ip='198.51.100.9', source_class='external')
        self.assertEqual(result, {'request_fast': False, 'events': []})


if __name__ == '__main__':
    unittest.main()
