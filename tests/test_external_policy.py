import contextlib
import csv
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import modules.module1_detect as detection
import ryu_controller_final as controller
from modules.maintenance_policy import load_maintenance_ips


class ExternalPolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / 'maintenance_whitelist.json'
        self.path.write_text(json.dumps({'allowed_ips': ['198.51.100.9']}))
        self.log_patch = patch.object(detection, 'LOG_DIR', self.tmp.name)
        self.log_patch.start()
        self.env_patch = patch.dict(os.environ, {'MAINTENANCE_WHITELIST_PATH': str(self.path), 'BASELINE_K': '3'})
        self.env_patch.start()
        self.detector = detection.Module1Detector()

    def tearDown(self):
        self.detector._log_file.close()
        self.env_patch.stop()
        self.log_patch.stop()
        self.tmp.cleanup()

    def check_external(self, ip, count=1):
        with contextlib.redirect_stdout(io.StringIO()):
            return self.detector.check(None, {'packets': count}, False, None,
                                       source_ip=ip, source_class='external',
                                       target_ips=['10.0.0.5'], switch_dpid=1, ingress_port=4)

    def test_authorized_and_unauthorized_external(self):
        authorized = self.check_external('198.51.100.9')
        self.assertEqual(authorized, {'request_fast': False, 'events': []})
        unauthorized = self.check_external('198.51.100.10')
        event = unauthorized['events'][0]
        self.assertEqual((event['reason'], event['source_ip'], event['target_ips']),
                         ('UNAUTHORIZED_EXTERNAL', '198.51.100.10', ['10.0.0.5']))
        self.assertEqual((event['switch_dpid'], event['ingress_port']), (1, 4))
        self.assertIsNone(event['threshold'])
        with open(self.detector.maintenance_audit_path, newline='') as file:
            rows = list(csv.DictReader(file))
        self.assertEqual([r['decision'] for r in rows], ['AUTHORIZED_MAINTENANCE', 'UNAUTHORIZED_EXTERNAL'])

    def test_external_does_not_divide_by_zero_or_use_k(self):
        self.detector.k = 0
        self.detector.baseline_stats = {'h1': {'packet_delta': {'packets_per_second_mean': 0,
                                                                'packets_per_second_sd': 0}}}
        event = self.check_external('203.0.113.1')['events'][0]
        self.assertEqual(event['reason'], 'UNAUTHORIZED_EXTERNAL')
        self.assertEqual(self.check_external('203.0.113.1', 0)['events'], [])

    def test_missing_invalid_and_valid_allowlist(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(load_maintenance_ips(str(self.path) + '.missing'), frozenset())
        self.assertIn('no IPs authorized', output.getvalue())
        for bad in ('{', '{}', '{"allowed_ips": "0.0.0.0"}',
                    '{"allowed_ips": ["not-an-ip"]}', '{"allowed_ips": ["::1"]}'):
            self.path.write_text(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                load_maintenance_ips(self.path)
        self.path.write_text('{"allowed_ips": ["192.0.2.1"]}')
        self.assertEqual(load_maintenance_ips(self.path), frozenset({'192.0.2.1'}))

    def test_internal_k_thresholds_fast_and_missing_baseline(self):
        expected = {2: 133.53910358305234, 3: 154.2033968969361}
        for k in (2, 3):
            with patch.dict(os.environ, {'BASELINE_K': str(k)}), contextlib.redirect_stdout(io.StringIO()):
                d = detection.Module1Detector()
                self.check_external('203.0.113.2')
                result = d.check('h5', {'packets': 10000, 'dst_ips': set(), 'dst_ports': set()}, False, 1.0)
                self.assertAlmostEqual(result['events'][0]['threshold'], expected[k])
                self.assertEqual(result['events'][0]['reason'], 'PACKET_BURST')
                d._log_file.close()
        normal = self.detector.check('h1', {'packets': 1, 'dst_ips': set(), 'dst_ports': set()}, False, 1.0)
        self.detector.check('h1', {'packets': 5, 'dst_ips': set(), 'dst_ports': set()}, False, 4.0)
        watch = self.detector.check('h1', {'packets': 5, 'dst_ips': set(), 'dst_ports': set()}, False, 4.0)
        self.assertEqual(normal, {'request_fast': False, 'events': []})
        self.assertEqual(watch, {'request_fast': True, 'events': []})
        missing = self.detector.check('h5', {}, False, None, source_ip='10.0.0.5', source_class='internal_missing_baseline')
        self.assertEqual(missing['events'][0]['reason'], 'BASELINE_MISSING')

    def test_unknown_packetin_is_flagged_but_still_forwarded(self):
        obj = object.__new__(controller.IoMTController)
        obj._classification_baseline = self.detector.baseline_stats
        obj._seen_source_classes = set()
        obj._classification_log_file = io.StringIO()
        obj._classification_log_writer = csv.writer(obj._classification_log_file)
        obj._packetin_counts = {}
        obj.mac_to_port = {1: {'bb': 2}}
        obj.detect_module = self.detector
        obj.fast_mode = False
        obj.latest_detection_events = {}
        obj._detection_event_log_file = io.StringIO()
        obj.add_flow = Mock()
        ofproto = SimpleNamespace(OFPP_FLOOD=0xfffffffb, OFP_NO_BUFFER=0xffffffff)
        parser = SimpleNamespace(OFPActionOutput=lambda port: ('output', port),
                                 OFPMatch=lambda **kw: kw,
                                 OFPPacketOut=lambda **kw: ('packet_out', kw))
        dp = SimpleNamespace(id=1, ofproto=ofproto, ofproto_parser=parser, send_msg=Mock())
        msg = SimpleNamespace(datapath=dp, match={'in_port': 4}, buffer_id=ofproto.OFP_NO_BUFFER, data=b'test')
        eth = SimpleNamespace(ethertype=controller.ether_types.ETH_TYPE_IP, src='aa', dst='bb')
        ip = SimpleNamespace(src='203.0.113.5', dst='10.0.0.5', proto=17)
        udp = SimpleNamespace(dst_port=5005)
        pkt = Mock()
        pkt.get_protocols.return_value = [eth]
        pkt.get_protocol.side_effect = lambda kind: ip if kind is controller.ipv4.ipv4 else udp if kind is controller.udp.udp else None
        with patch.object(controller.packet, 'Packet', return_value=pkt), patch.object(controller, 'FORCE_FAST', False), patch.object(controller, 'OBSERVATION_ONLY', False), contextlib.redirect_stdout(io.StringIO()):
            obj._packet_in_handler(SimpleNamespace(msg=msg))
        event = obj.latest_detection_events[1][0]
        self.assertEqual((event['source_ip'], event['reason']), ('203.0.113.5', 'UNAUTHORIZED_EXTERNAL'))
        self.assertEqual(json.loads(obj._detection_event_log_file.getvalue())['target_ips'], ['10.0.0.5'])
        obj.add_flow.assert_called_once()  # Existing forwarding flow, not a DROP rule.
        dp.send_msg.assert_called_once()
        # An internal address observed on external ingress is not asserted to be that hospital host.
        ip.src = '10.0.0.1'
        with patch.object(controller.packet, 'Packet', return_value=pkt), patch.object(controller, 'FORCE_FAST', False), patch.object(controller, 'OBSERVATION_ONLY', False), contextlib.redirect_stdout(io.StringIO()):
            obj._packet_in_handler(SimpleNamespace(msg=msg))
        spoofed = obj.latest_detection_events[1][0]
        self.assertEqual(spoofed['source_ip'], '10.0.0.1')
        self.assertIsNone(spoofed['host_id'])

    def test_existing_external_flow_counter_records_later_activity(self):
        obj = object.__new__(controller.IoMTController)
        obj._classification_baseline = self.detector.baseline_stats
        obj._seen_source_classes = set()
        obj._classification_log_file = io.StringIO()
        obj._classification_log_writer = csv.writer(obj._classification_log_file)
        obj._prev = {}
        obj._external_prev = {}
        obj._primed_datapaths = set()
        obj._packetin_counts = {}
        stat = SimpleNamespace(match={'ipv4_src': '203.0.113.5', 'ipv4_dst': '10.0.0.5',
                                      'ip_proto': 17, 'udp_dst': 5005, 'in_port': 4},
                               duration_sec=10, duration_nsec=0, packet_count=5, byte_count=500)
        with contextlib.redirect_stdout(io.StringIO()):
            obj._summarize(1, [stat])
            self.assertEqual(obj._external_flow_observations, [])
            stat.packet_count = 8
            stat.duration_sec = 11
            obj._summarize(1, [stat])
        self.assertEqual(obj._external_flow_observations, [('203.0.113.5', '10.0.0.5', 4, 3)])

    def test_flow_reply_emits_unknown_existing_flow_event(self):
        obj = object.__new__(controller.IoMTController)
        obj._classification_baseline = self.detector.baseline_stats
        obj._seen_source_classes = set()
        obj._classification_log_file = io.StringIO()
        obj._classification_log_writer = csv.writer(obj._classification_log_file)
        obj._prev = {}
        obj._external_prev = {}
        obj._primed_datapaths = set()
        obj._packetin_counts = {}
        obj._pending = {}
        obj._last_reply_time = {}
        obj.latest_summary = {}
        obj.latest_detection_events = {}
        obj._detection_event_log_file = io.StringIO()
        obj._log_summary = Mock()
        obj._flow_log_file = io.StringIO()
        obj._flow_log_writer = csv.writer(obj._flow_log_file)
        obj.fast_mode = False
        obj.detect_module = self.detector
        obj.pilot_port_scan = None
        obj.trigger_fast_mode = Mock()
        stat = SimpleNamespace(match={'ipv4_src': '203.0.113.5', 'ipv4_dst': '10.0.0.5',
                                      'ip_proto': 17, 'udp_dst': 5005, 'in_port': 4},
                               duration_sec=10, duration_nsec=0, packet_count=5, byte_count=500)
        dp = SimpleNamespace(id=1, ofproto=SimpleNamespace(OFPMPF_REPLY_MORE=1))
        ev = SimpleNamespace(msg=SimpleNamespace(datapath=dp, body=[stat], flags=0))
        with patch.object(controller, 'FORCE_FAST', False), patch.object(controller, 'OBSERVATION_ONLY', False), contextlib.redirect_stdout(io.StringIO()):
            obj.flow_stats_reply_handler(ev)
            self.assertEqual(obj.latest_detection_events[1], [])
            stat.packet_count = 8
            stat.duration_sec = 11
            obj.flow_stats_reply_handler(ev)
        event = obj.latest_detection_events[1][0]
        self.assertEqual((event['source_ip'], event['target_ips'], event['reason']),
                         ('203.0.113.5', ['10.0.0.5'], 'UNAUTHORIZED_EXTERNAL'))
        self.assertEqual(event['observed_value'], 3)
        self.assertEqual(json.loads(obj._detection_event_log_file.getvalue())['ingress_port'], 4)


if __name__ == '__main__':
    unittest.main()
