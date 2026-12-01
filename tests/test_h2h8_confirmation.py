import contextlib
import io
import tempfile
import unittest
from unittest.mock import patch
import modules.module1_detect as m


class PacketConfirmationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        with patch.object(m, 'LOG_DIR', self.tmp.name), contextlib.redirect_stdout(io.StringIO()):
            self.d = m.Module1Detector()
        self.addCleanup(self.d._log_file.close)

    def check(self, host, packets, interval=1):
        with contextlib.redirect_stdout(io.StringIO()):
            return self.d.check(host, {'packets': packets, 'dst_ips': set(), 'dst_ports': set()}, False, interval)

    def test_h2_h8_spike_reset_sustained_and_crossing(self):
        for host, high in [('h1', 2), ('h2', 4), ('h8', 2)]:
            with self.subTest(host=host):
                self.assertEqual(self.check(host, high)['events'], [])
                self.assertEqual(self.check(host, 0)['events'], [])
                self.assertEqual(self.check(host, high)['events'], [])
                result = self.check(host, high)
                self.assertEqual([e['reason'] for e in result['events']], ['PACKET_BURST'])
                self.assertEqual(self.check(host, high)['events'], [])
                self.assertEqual(self.check(host, 0)['events'], [])
                self.assertEqual(self.check(host, high)['events'], [])
                self.assertEqual([e['reason'] for e in self.check(host, high)['events']], ['PACKET_BURST'])

    def test_missing_interval_breaks_streak(self):
        self.check('h8', 2)
        self.check('h8', 2, None)
        self.assertEqual(self.check('h8', 2)['events'], [])

    def test_h5_first_breach_remains_immediate(self):
        result = self.check('h5', 500)
        self.assertEqual([e['reason'] for e in result['events']], ['PACKET_BURST'])

    def test_other_features_do_not_wait_for_packet_confirmation(self):
        with contextlib.redirect_stdout(io.StringIO()):
            result = self.d.check('h8', {'packets': 2, 'dst_ips': {'a','b'}, 'dst_ports': {5005,6000}}, False, 1)
        self.assertEqual({e['reason'] for e in result['events']}, {'LATERAL_MOVEMENT', 'PORT_SCAN'})


if __name__ == '__main__':
    unittest.main()
