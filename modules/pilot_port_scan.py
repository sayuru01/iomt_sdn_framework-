"""Temporary h8 detection pilots; not a validated production detector."""

import csv
import os
import time


class PilotPortScan:
    TARGET_IP = '10.0.0.8'
    PORT_LIMIT = 2  # Trial value includes the two-port benign pilot.
    PACKET_LIMIT = 55  # Trial bound based on the simulator's 45–55 packet cycle.

    def __init__(self, log_dir):
        stamp = time.strftime('%Y%m%d_%H%M%S')
        self.log_path = os.path.join(log_dir, f'pilot_h8_port_alerts_{stamp}.csv')
        self._log_file = open(self.log_path, 'w', newline='')
        self._writer = csv.writer(self._log_file)
        self._writer.writerow(['timestamp', 'source_ip', 'target_ip', 'attack_type',
                               'distinct_ports', 'trial_limit', 'window_start'])
        self._log_file.flush()
        self.burst_log_path = os.path.join(log_dir, f'pilot_h8_burst_alerts_{stamp}.csv')
        self._burst_log_file = open(self.burst_log_path, 'w', newline='')
        self._burst_writer = csv.writer(self._burst_log_file)
        self._burst_writer.writerow(['timestamp', 'source_ip', 'target_ip', 'attack_type',
                                     'packets', 'trial_limit', 'window_start'])
        self._burst_log_file.flush()
        self._window = None
        self._ports = {}
        self._alerted = set()
        self._packets = {}
        self._burst_alerted = set()

    def check(self, timestamp, observations):
        # Fixed one-second bins use reply processing time, not packet arrival time.
        window = int(timestamp)
        if window != self._window:
            self._window = window
            self._ports.clear()
            self._alerted.clear()
            self._packets.clear()
            self._burst_alerted.clear()
        for host, src_ip, dst_ip, protocol, port, count, origin in observations:
            if dst_ip != self.TARGET_IP or count <= 0:
                continue
            self._packets[src_ip] = self._packets.get(src_ip, 0) + count
            if self._packets[src_ip] > self.PACKET_LIMIT and src_ip not in self._burst_alerted:
                row = [f'{timestamp:.3f}', src_ip, dst_ip, 'PACKET_BURST',
                       self._packets[src_ip], self.PACKET_LIMIT, window]
                self._burst_writer.writerow(row)
                self._burst_log_file.flush()
                self._burst_alerted.add(src_ip)
                print(f'[!] PILOT PACKET_BURST source={src_ip} target={dst_ip} '
                      f'packets={self._packets[src_ip]} trial_limit={self.PACKET_LIMIT}')
            if port is None:
                continue
            ports = self._ports.setdefault(src_ip, set())
            ports.add(port)
            if len(ports) > self.PORT_LIMIT and src_ip not in self._alerted:
                row = [f'{timestamp:.3f}', src_ip, dst_ip, 'PORT_SCAN',
                       len(ports), self.PORT_LIMIT, window]
                self._writer.writerow(row)
                self._log_file.flush()
                self._alerted.add(src_ip)
                print(f'[!] PILOT PORT_SCAN source={src_ip} target={dst_ip} '
                      f'distinct_ports={len(ports)} trial_limit={self.PORT_LIMIT}')
