import contextlib
import csv
import io
import os
import tempfile
import unittest
from unittest.mock import patch

import modules.module1_detect as detection


class ExternalDedupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log_patch = patch.object(detection, 'LOG_DIR', self.tmp.name)
        self.env_patch = patch.dict(os.environ, {'MAINTENANCE_WHITELIST_PATH': self.tmp.name + '/absent.json',
                                                 'EXTERNAL_DEDUP_SECONDS': '5'})
        self.log_patch.start()
        self.env_patch.start()
        with contextlib.redirect_stdout(io.StringIO()):
            self.detector = detection.Module1Detector()

    def tearDown(self):
        self.detector._log_file.close()
        self.env_patch.stop()
        self.log_patch.stop()
        self.tmp.cleanup()

    def test_continuous_observations_one_event_raw_observations_retained(self):
        events = []
        with patch.object(detection.time, 'monotonic', side_effect=[0, 2, 4, 6, 8]), contextlib.redirect_stdout(io.StringIO()):
            for target in ('10.0.0.5', '10.0.0.6', '10.0.0.5', '10.0.0.6', '10.0.0.5'):
                result = self.detector.check(None, {'packets': 1}, False, None,
                                             source_ip='203.0.113.7', source_class='external',
                                             target_ips=[target], switch_dpid=1, ingress_port=4)
                events.extend(result['events'])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]['target_ips'], ['10.0.0.5'])
        with open(self.detector.maintenance_audit_path, newline='') as file:
            self.assertEqual(len(list(csv.DictReader(file))), 5)

    def test_inactivity_and_different_sources_create_new_events(self):
        with patch.object(detection.time, 'monotonic', side_effect=[0, 1, 5]), contextlib.redirect_stdout(io.StringIO()):
            def check(ip):
                return self.detector.check(None, {'packets': 1}, False, None,
                                           source_ip=ip, source_class='external')['events']
            self.assertEqual(len(check('203.0.113.7')), 1)
            self.assertEqual(len(check('203.0.113.8')), 1)
            self.assertEqual(len(check('203.0.113.7')), 1)

    def test_invalid_dedup_interval_rejected(self):
        for value in ('0', '-1', 'nan', 'inf'):
            with self.subTest(value=value), patch.dict(os.environ, {'EXTERNAL_DEDUP_SECONDS': value}), self.assertRaises(ValueError):
                detection.Module1Detector()


if __name__ == '__main__':
    unittest.main()
