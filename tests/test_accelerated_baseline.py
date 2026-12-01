import csv
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'simulators'))
import traffic_sim


class AcceleratedBaselineTests(unittest.TestCase):
    def test_override_only_sparse_hosts_and_default(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(traffic_sim.simulator_interval('h4'), 300)
            self.assertEqual(traffic_sim.simulator_interval('h8'), 1)
        with patch.dict(os.environ, {'BURST_INTERVAL_OVERRIDE': '5'}, clear=True):
            for host in ('h4', 'h5', 'h6', 'h7', 'h9'):
                self.assertEqual(traffic_sim.simulator_interval(host), 5)
            self.assertEqual(traffic_sim.simulator_interval('h8'), 1)
        for value in ('0', '-1', 'nan', 'inf', 'bad'):
            with self.subTest(value=value), patch.dict(os.environ, {'BURST_INTERVAL_OVERRIDE': value}, clear=True):
                with self.assertRaises(ValueError):
                    traffic_sim.simulator_interval('h4')

    def test_candidate_file_and_coverage_use_same_active_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            baseline = tmp / 'baseline.csv'
            flow = tmp / 'flow.csv'
            candidate = tmp / 'candidate.json'
            with baseline.open('w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(['timestamp','datapath_id','host','packet_delta','distinct_dst_ips','distinct_dst_ports','fast_mode','poll_interval_s'])
                writer.writerows([['11.000',2,'h4',100,3,1,0,1],['12.000',2,'h4',100,4,2,0,1],['13.000',2,'h4',1,1,1,0,1]])
            with flow.open('w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(['timestamp','datapath_id','source_host','source_ip','destination_ip','protocol','destination_port','packet_delta','poll_interval_s','observation_source'])
                writer.writerows([['11.000',2,'h4','10.0.0.4','10.0.0.6',17,5005,100,1,'flow_counter'],['12.000',2,'h4','10.0.0.4','10.0.0.7',17,5006,100,1,'flow_counter']])
            env = dict(os.environ, BASELINE_INPUT=str(baseline), BASELINE_OUTPUT=str(candidate))
            result = subprocess.run([sys.executable, '-B', str(ROOT/'calc_baseline2.py'), '0'], env=env, cwd=tmp, text=True, capture_output=True, check=True)
            self.assertIn('Baseline statistics saved: ' + str(candidate), result.stdout)
            self.assertEqual(json.loads(candidate.read_text())['h4']['dst_ports']['mean'], 1.5)
            coverage = subprocess.run([sys.executable, '-B', str(ROOT/'experiments/baseline_jitter_coverage.py'), str(baseline), str(flow), '0'], text=True, capture_output=True, check=True)
            self.assertIn('h4,2,2,1,1', coverage.stdout)


if __name__ == '__main__':
    unittest.main()
