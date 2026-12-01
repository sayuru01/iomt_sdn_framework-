import contextlib
import io
import json
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import modules.module1_detect as detection
from modules.module3_contain import Module3Contain, DROP_PRIORITY
import ryu_controller_final as controller


class ContainmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log_patch = patch.object(detection, 'LOG_DIR', self.tmp.name)
        self.log_patch.start()
        self.addCleanup(self.log_patch.stop)
        self.env_patch = patch.dict('os.environ', {'MAINTENANCE_WHITELIST_PATH': self.tmp.name + '/absent'})
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)
        with contextlib.redirect_stdout(io.StringIO()):
            self.detector = detection.Module1Detector()
        self.addCleanup(self.detector._log_file.close)
        self.parser = SimpleNamespace(OFPMatch=lambda **kw: kw,
                                      OFPFlowMod=lambda **kw: SimpleNamespace(kind='flow', **kw),
                                      OFPBarrierRequest=lambda dp: SimpleNamespace(kind='barrier'))
        self.dp = SimpleNamespace(id=1, ofproto_parser=self.parser,
                                  ofproto=SimpleNamespace(OFPFC_ADD=0), send_msg=Mock())
        counter = iter(range(1, 100))
        self.dp.set_xid = lambda msg: setattr(msg, 'xid', next(counter))
        self.schedule = Mock()
        self.module = Module3Contain({1: self.dp}, self.tmp.name, self.schedule)
        self.controller = object.__new__(controller.IoMTController)
        self.controller.latest_detection_events = {}
        self.controller._detection_event_log_file = io.StringIO()
        self.controller.contain_module = self.module

    def deliver(self, events):
        with contextlib.redirect_stdout(io.StringIO()):
            self.controller._record_detection_events(1, events)

    def external(self, ip='203.0.113.5'):
        with contextlib.redirect_stdout(io.StringIO()):
            return self.detector.check(None, {'packets': 1}, False, None, source_ip=ip,
                                       source_class='external', target_ips=['10.0.0.5'],
                                       switch_dpid=1, ingress_port=4)['events']

    def entries(self):
        with open(self.module.log_path) as f:
            return [json.loads(line) for line in f]

    def test_external_rule_and_repeated_events_suppressed(self):
        events = self.external()
        self.deliver(events)
        self.deliver(events)
        self.assertEqual(self.dp.send_msg.call_count, 2)
        flow = self.dp.send_msg.call_args_list[0].args[0]
        self.assertEqual(flow.match, {'in_port': 4, 'eth_type': 0x800, 'ipv4_src': '203.0.113.5'})
        self.assertEqual((flow.priority, flow.table_id, flow.instructions), (DROP_PRIORITY, 0, []))
        self.assertNotEqual(flow.match['ipv4_src'], '203.0.113.6')
        with contextlib.redirect_stdout(io.StringIO()):
            self.module.barrier_reply(self.dp, self.dp.send_msg.call_args_list[1].args[0].xid)
        self.deliver(events)
        self.assertEqual(self.dp.send_msg.call_count, 2)
        self.assertEqual([e['status'] for e in self.entries()], ['requested', 'duplicate_suppressed', 'barrier_confirmed', 'duplicate_suppressed'])
        self.assertEqual(self.entries()[0]['target_ips'], ['10.0.0.5'])

    def test_authorized_and_missing_baseline_no_block(self):
        self.detector.maintenance_ips = {'203.0.113.9'}
        self.deliver(self.external('203.0.113.9'))
        missing = self.detector.check('h5', {}, False, None, source_ip='10.0.0.5', source_class='internal_missing_baseline', switch_dpid=1, ingress_port=1)
        self.deliver(missing['events'])
        self.assertEqual(missing['events'][0]['reason'], 'BASELINE_MISSING')
        self.dp.send_msg.assert_not_called()

    def test_internal_threshold_breach_requests_source_block(self):
        with contextlib.redirect_stdout(io.StringIO()):
            first = self.detector.check('h1', {'packets': 100, 'dst_ips': set(), 'dst_ports': set()}, False, 1,
                                        source_ip='10.0.0.1', source_class='internal_known', switch_dpid=1, ingress_port=1)
            result = self.detector.check('h1', {'packets': 100, 'dst_ips': set(), 'dst_ports': set()}, False, 1,
                                         source_ip='10.0.0.1', source_class='internal_known', switch_dpid=1, ingress_port=1)
        self.deliver(first['events'])
        self.dp.send_msg.assert_not_called()
        self.deliver(result['events'])
        self.assertEqual(self.dp.send_msg.call_args_list[0].args[0].match['ipv4_src'], '10.0.0.1')
        self.assertEqual(self.entries()[0]['reason'], 'PACKET_BURST')

    def test_disconnected_error_and_timeout_are_reported(self):
        event = self.external()[0]
        self.module.datapaths.clear()
        self.deliver([event])
        self.assertEqual(self.entries()[-1]['status'], 'disconnected')
        self.module.datapaths[1] = self.dp
        self.deliver([event])
        flow = self.dp.send_msg.call_args_list[0].args[0]
        with contextlib.redirect_stdout(io.StringIO()):
            self.module.switch_error(self.dp, flow.xid, 3, 4)
        self.assertEqual(self.entries()[-1]['status'], 'switch_error')
        self.deliver([event])
        args = self.schedule.call_args.args
        with contextlib.redirect_stdout(io.StringIO()):
            args[1](*args[2:])
        self.assertEqual(self.entries()[-1]['status'], 'timeout')
        self.assertFalse(self.module.active)

    def test_disconnect_pending_and_send_failure(self):
        event = self.external()[0]
        self.deliver([event])
        with contextlib.redirect_stdout(io.StringIO()):
            self.module.disconnected(self.dp)
        self.assertEqual(self.entries()[-1]['status'], 'disconnected')
        self.dp.send_msg.side_effect = RuntimeError('send failed')
        self.deliver([event])
        self.assertEqual(self.entries()[-1]['status'], 'send_failed')
        self.assertFalse(self.module.active)

    def test_missing_ingress_rejected(self):
        event = self.external()[0]
        event['ingress_port'] = None
        self.deliver([event])
        self.assertEqual(self.entries()[-1]['status'], 'rejected')
        self.dp.send_msg.assert_not_called()


if __name__ == '__main__':
    unittest.main()
