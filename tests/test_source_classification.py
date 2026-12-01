import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import Mock, patch

import modules.module1_detect as detection
import ryu_controller_final as controller
from modules.source_classification import classify_source


class SourceClassificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open('baseline_stats.json') as f:
            cls.baseline = json.load(f)

    def classify(self, ip, dpid, port, baseline=None):
        return classify_source(ip, dpid, port, controller.HOSPITAL_HOSTS,
                               self.baseline if baseline is None else baseline,
                               controller.EXTERNAL_INGRESSES)

    def test_hospital_hosts_and_external_ingress(self):
        for ip, (host, dpid, port) in controller.HOSPITAL_HOSTS.items():
            with self.subTest(host=host):
                self.assertEqual(self.classify(ip, dpid, port), 'internal_known')
        self.assertEqual(self.classify('10.0.0.10', 1, 4), 'external')
        self.assertEqual(self.classify('198.51.100.9', 1, 4), 'external')
        self.assertEqual(self.classify('198.51.100.9', 1, 5), 'unclassified')
        self.assertEqual(self.classify('10.0.0.1', 1, 2), 'unclassified')
        self.assertEqual(self.classify('10.0.0.10', 1, 3), 'unclassified')

    def test_missing_or_invalid_internal_baseline(self):
        baseline = dict(self.baseline)
        del baseline['h1']
        self.assertEqual(self.classify('10.0.0.1', 1, 1, baseline), 'internal_missing_baseline')
        baseline['h1'] = {'packet_delta': {}}
        self.assertEqual(self.classify('10.0.0.1', 1, 1, baseline), 'internal_missing_baseline')

    def test_controller_classifies_before_ignoring_unknown_and_never_blocks(self):
        obj = object.__new__(controller.IoMTController)
        output = io.StringIO()
        obj._classification_baseline = self.baseline
        obj._seen_source_classes = set()
        obj._classification_log_writer = csv.writer(output)
        obj._classification_log_file = output
        obj._prev = {}
        obj._external_prev = {}
        obj._primed_datapaths = {1}
        obj._packetin_counts = {}
        obj._flow_observations = []

        def flow(src, port):
            return SimpleNamespace(match={'ipv4_src': src, 'ipv4_dst': '10.0.0.5',
                                          'ip_proto': 17, 'udp_dst': 5005, 'in_port': port},
                                   duration_sec=1, duration_nsec=0, packet_count=5, byte_count=500)

        with redirect_stdout(io.StringIO()):
            result = obj._summarize(1, [flow('198.51.100.9', 4), flow('10.0.0.10', 4),
                                        flow('10.0.0.1', 1)])
        rows = list(csv.reader(io.StringIO(output.getvalue())))
        self.assertTrue(any(row[1] == '198.51.100.9' and row[5] == 'external' for row in rows))
        self.assertEqual(result['h10']['packets'], 5)
        self.assertEqual(result['h1']['packets'], 5)
        self.assertEqual(len(obj._flow_observations), 2)
        # _summarize has no datapath/FlowMod and never installs a DROP rule.

    def test_existing_detector_watch_behavior(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(detection, 'LOG_DIR', tmp):
            detector = detection.Module1Detector()
            normal = detector.check('h1', {'packets': 1, 'dst_ips': set(),
                                           'dst_ports': set()}, False, 1.0)
            detector.check('h1', {'packets': 5, 'dst_ips': set(), 'dst_ports': set()}, False, 4.0)
            watch = detector.check('h1', {'packets': 5, 'dst_ips': set(),
                                          'dst_ports': set()}, False, 4.0)
            self.assertEqual(normal, {'request_fast': False, 'events': []})
            self.assertEqual(watch, {'request_fast': True, 'events': []})
            self.assertEqual(detector.alerts, [])
            detector._log_file.close()

    def test_controller_skips_missing_baseline_and_preserves_fast_request(self):
        obj = object.__new__(controller.IoMTController)
        obj._classification_baseline = dict(self.baseline)
        del obj._classification_baseline['h5']
        output = io.StringIO()
        obj._seen_source_classes = set()
        obj._classification_log_writer = csv.writer(output)
        obj._classification_log_file = output
        obj._pending = {}
        obj._last_reply_time = {}
        obj.latest_summary = {}
        obj.latest_detection_events = {}
        obj._detection_event_log_file = io.StringIO()
        obj._flow_observations = []
        obj._external_flow_observations = []
        obj._summarize = Mock(return_value={h: {'dst_ips': set()} for h in ('h4', 'h5', 'h6')})
        obj._log_summary = Mock()
        obj._flow_log_file = io.StringIO()
        obj._flow_log_writer = csv.writer(obj._flow_log_file)
        obj.fast_mode = False
        obj.pilot_port_scan = None
        obj.detect_module = SimpleNamespace(check=Mock(side_effect=lambda host, *args, **kwargs: {
            'request_fast': host == 'h4',
            'events': [{'reason': 'BASELINE_MISSING'}] if kwargs['source_class'] == 'internal_missing_baseline' else [],
        }))
        obj.trigger_fast_mode = Mock()
        dp = SimpleNamespace(id=2, ofproto=SimpleNamespace(OFPMPF_REPLY_MORE=1))
        ev = SimpleNamespace(msg=SimpleNamespace(datapath=dp, body=[], flags=0))
        with patch.object(controller, 'FORCE_FAST', False), patch.object(controller, 'OBSERVATION_ONLY', False), redirect_stdout(io.StringIO()):
            obj.flow_stats_reply_handler(ev)
        called = [call.args[0] for call in obj.detect_module.check.call_args_list]
        self.assertEqual(called, ['h4', 'h5', 'h6'])
        self.assertEqual(obj.latest_detection_events[2], [{'reason': 'BASELINE_MISSING'}])
        obj.trigger_fast_mode.assert_called_once()
        self.assertTrue(any(row[-1] == 'BASELINE_MISSING' and row[2] == 'h5'
                            for row in csv.reader(io.StringIO(output.getvalue()))))


if __name__ == '__main__':
    unittest.main()
