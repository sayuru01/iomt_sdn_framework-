"""Per-host threshold detection and requests for fast polling."""

import csv
import json
import math
import os
import time
from modules.detection_event import make_detection_event
from modules.maintenance_policy import load_maintenance_ips


WATCH_TRIGGER_RATIO = 0.5
WATCH_CONSECUTIVE_WINDOWS = 2
PACKET_CONFIRM_HOSTS = {'h1', 'h2', 'h8'}
PACKET_CONFIRM_WINDOWS = 2
WATCH_SD_EPSILON = 1e-9
JITTER_HOSTS = {'h4', 'h5', 'h6', 'h7', 'h9'}
# Normal simulator targets include the configured extra-IP jitter choice.
NORMAL_JITTER_PORTS = frozenset({5005, 5006})
NORMAL_JITTER_TARGETS = {
    'h4': frozenset({'10.0.0.6', '10.0.0.5', '10.0.0.9', '10.0.0.7'}),
    'h5': frozenset({'10.0.0.6', '10.0.0.9', '10.0.0.4'}),
    'h6': frozenset({'10.0.0.7', '10.0.0.4', '10.0.0.9'}),
    'h7': frozenset({'10.0.0.6', '10.0.0.9', '10.0.0.5'}),
    'h9': frozenset({'10.0.0.6', '10.0.0.7', '10.0.0.8', '10.0.0.4'}),
}
LOG_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'logs')


class Module1Detector:
    def __init__(self):
        stats_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'baseline_stats.json')
        with open(stats_path) as f:
            self.baseline_stats = json.load(f)
        self.k = float(os.environ.get('BASELINE_K', '3'))
        default_allowlist = os.path.join(os.path.dirname(stats_path), 'maintenance_whitelist.json')
        self.maintenance_ips = load_maintenance_ips(os.environ.get('MAINTENANCE_WHITELIST_PATH', default_allowlist))
        self.external_dedup_seconds = float(os.environ.get('EXTERNAL_DEDUP_SECONDS', '5'))
        if not math.isfinite(self.external_dedup_seconds) or self.external_dedup_seconds <= 0:
            raise ValueError('EXTERNAL_DEDUP_SECONDS must be a positive finite number')
        self._external_last_seen = {}
        self.alert_state = {}
        self._watch_streak = {}
        self._packet_breach_streak = {}
        self.alerts = []
        self._missing_baseline_reported = set()
        os.makedirs(LOG_DIR, exist_ok=True)
        stamp = time.strftime('%Y%m%d_%H%M%S')
        self.log_path = os.path.join(LOG_DIR, f'detection_alerts_{stamp}.csv')
        self._log_file = open(self.log_path, 'w', newline='')
        self._log_writer = csv.writer(self._log_file)
        self._log_writer.writerow([
            'timestamp', 'host', 'feature', 'attack_type',
            'observed_value', 'threshold_value',
        ])
        self._log_file.flush()
        self.watch_diagnostic_path = os.path.join(LOG_DIR, f'watch_triggers_{stamp}.csv')
        with open(self.watch_diagnostic_path, 'w', newline='') as diagnostic:
            csv.writer(diagnostic).writerow([
                'timestamp', 'host', 'feature', 'observed_value', 'baseline_mean',
                'watch_threshold', 'detection_threshold', 'poll_interval_s',
            ])
        self.maintenance_audit_path = os.path.join(LOG_DIR, f'maintenance_decisions_{stamp}.csv')
        with open(self.maintenance_audit_path, 'w', newline='') as audit:
            csv.writer(audit).writerow(['timestamp', 'source_ip', 'target_ips', 'switch_dpid', 'ingress_port', 'decision'])

    def check(self, host, summary_for_host, fast_mode_active, poll_interval, *,
              source_ip=None, source_class='internal_known', target_ips=None,
              switch_dpid=None, ingress_port=None):
        result = {'request_fast': False, 'events': []}
        if source_class == 'external':
            if not source_ip:
                raise ValueError('external source IP is required')
            if summary_for_host.get('packets', 0) <= 0:
                return result
            timestamp = time.time()
            authorized = source_ip in self.maintenance_ips
            decision = 'AUTHORIZED_MAINTENANCE' if authorized else 'UNAUTHORIZED_EXTERNAL'
            with open(self.maintenance_audit_path, 'a', newline='') as audit:
                csv.writer(audit).writerow([timestamp, source_ip, json.dumps(target_ips or []), switch_dpid, ingress_port, decision])
            if not authorized:
                now = time.monotonic()
                previous = self._external_last_seen.get(source_ip)
                self._external_last_seen[source_ip] = now
                if previous is not None and now - previous < self.external_dedup_seconds:
                    return result
                result['events'].append(make_detection_event(
                    source_ip=source_ip, host_id=host, target_ips=target_ips,
                    source_class=source_class, reason=decision, timestamp=timestamp,
                    switch_dpid=switch_dpid, ingress_port=ingress_port,
                    observed_feature='packets_observed', observed_value=summary_for_host['packets'],
                ))
                print(f'[!] {decision}: source={source_ip} target={target_ips or []} dpid={switch_dpid} port={ingress_port}')
            return result
        if source_class == 'internal_missing_baseline' or (source_class == 'internal_known' and host not in self.baseline_stats):
            self._packet_breach_streak.pop(host, None)
            key = (host, source_ip)
            if key not in self._missing_baseline_reported:
                result['events'].append(make_detection_event(
                    source_ip=source_ip, host_id=host, target_ips=target_ips,
                    source_class='internal_missing_baseline', reason='BASELINE_MISSING',
                    timestamp=time.time(), switch_dpid=switch_dpid, ingress_port=ingress_port,
                ))
                self._missing_baseline_reported.add(key)
            return result
        if source_class != 'internal_known':
            return result
        self._missing_baseline_reported.discard((host, source_ip))
        if poll_interval is None or poll_interval <= 0:
            self._packet_breach_streak.pop(host, None)
            return result

        observed = {
            'packet_delta': summary_for_host['packets'],
            'dst_ips': len(summary_for_host['dst_ips']),
            'dst_ports': len(summary_for_host['dst_ports']),
        }
        request_fast = False
        host_stats = self.baseline_stats[host]
        watch_enabled = all(
            host_stats[feature]['packets_per_second_sd' if feature == 'packet_delta' else 'sd'] > WATCH_SD_EPSILON
            for feature in ('packet_delta', 'dst_ips', 'dst_ports')
        )
        for feature in ('packet_delta', 'dst_ips', 'dst_ports'):
            key = (host, feature)
            # Known normal simulator destinations/ports are not scan alerts.
            if host in NORMAL_JITTER_TARGETS:
                if feature == 'dst_ips' and summary_for_host['dst_ips'].issubset(NORMAL_JITTER_TARGETS[host]):
                    self.alert_state[key] = False
                    self._watch_streak[key] = 0
                    continue
                if feature == 'dst_ports' and summary_for_host['dst_ports'].issubset(NORMAL_JITTER_PORTS):
                    self.alert_state[key] = False
                    self._watch_streak[key] = 0
                    continue
            value = observed[feature] / poll_interval if feature == 'packet_delta' else observed[feature]
            stats = self.baseline_stats[host][feature]
            if feature == 'packet_delta':
                baseline_mean = stats['packets_per_second_mean']
                baseline_sd = stats['packets_per_second_sd']
            else:
                baseline_mean = stats['mean']
                baseline_sd = stats['sd']
            threshold = baseline_mean + self.k * baseline_sd
            watch_threshold = baseline_mean + WATCH_TRIGGER_RATIO * (threshold - baseline_mean)
            ratio = value / threshold
            if watch_enabled and value >= watch_threshold:
                self._watch_streak[key] = min(self._watch_streak.get(key, 0) + 1, WATCH_CONSECUTIVE_WINDOWS)
            else:
                self._watch_streak[key] = 0
            confirmed = True
            if feature == 'packet_delta' and host in PACKET_CONFIRM_HOSTS:
                if ratio > 1.0:
                    self._packet_breach_streak[host] = min(
                        self._packet_breach_streak.get(host, 0) + 1, PACKET_CONFIRM_WINDOWS)
                else:
                    self._packet_breach_streak[host] = 0
                    if ratio < 1.0:
                        self.alert_state[key] = False
                confirmed = self._packet_breach_streak[host] >= PACKET_CONFIRM_WINDOWS
            if ratio > 1.0 and self.alert_state.get(key) is not True and confirmed:
                attack_type = (
                    'PACKET_BURST' if feature == 'packet_delta'
                    else 'PORT_SCAN' if feature == 'dst_ports'
                    else 'LATERAL_MOVEMENT'
                )
                timestamp = time.time()
                alert = (timestamp, host, feature, attack_type, value, threshold)
                print(f'[!] {timestamp:.3f} {host} {attack_type} '
                      f'{feature}={value} threshold={threshold}')
                self.alerts.append(alert)
                self._log_writer.writerow(alert)
                self._log_file.flush()
                self.alert_state[key] = True
                result['events'].append(make_detection_event(
                    source_ip=source_ip, host_id=host, target_ips=target_ips,
                    source_class=source_class, reason=attack_type, timestamp=timestamp,
                    switch_dpid=switch_dpid, ingress_port=ingress_port,
                    observed_feature=feature, observed_value=value, threshold=threshold,
                ))
            elif (watch_enabled and value >= watch_threshold and not fast_mode_active
                  and self._watch_streak[key] >= WATCH_CONSECUTIVE_WINDOWS):
                request_fast = True
                try:
                    with open(self.watch_diagnostic_path, 'a', newline='') as diagnostic:
                        csv.writer(diagnostic).writerow([
                            time.time(), host, feature, value, baseline_mean,
                            watch_threshold, threshold, poll_interval,
                        ])
                except OSError as exc:
                    print(f'[!] Watch diagnostic logging failed: {exc}')
            elif ratio < WATCH_TRIGGER_RATIO and host in JITTER_HOSTS:
                self.alert_state[key] = False
            elif host not in JITTER_HOSTS and ratio < 1.0:
                self.alert_state[key] = False
        result['request_fast'] = request_fast
        return result
