"""Inspect actual flow-observation coverage for baseline active rows.

Active rows are polling windows, not necessarily individual simulator cycles.
The two input logs must belong to the same controller run.
"""
import argparse
import collections
import csv
import math

HOSTS = ('h4', 'h5', 'h6', 'h7', 'h9')
EXTRA = {'h4': '10.0.0.7', 'h5': '10.0.0.4', 'h6': '10.0.0.9',
         'h7': '10.0.0.5', 'h9': '10.0.0.6'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline_csv')
    parser.add_argument('flow_csv')
    parser.add_argument('cut', type=float, help='same cutoff supplied to calc_baseline2.py')
    args = parser.parse_args()
    if not math.isfinite(args.cut):
        parser.error('cut must be finite')
    active = collections.defaultdict(set)
    with open(args.baseline_csv, newline='') as file:
        for row in csv.DictReader(file):
            try:
                h = row['host']
                timestamp = float(row['timestamp'])
                interval = float(row['poll_interval_s'])
                packets = int(row['packet_delta'])
            except (ValueError, KeyError, TypeError):
                continue
            if (h in HOSTS and timestamp >= args.cut + 10 and math.isfinite(timestamp)
                    and math.isfinite(interval) and 0.5 <= interval <= 5 and packets > 20):
                active[h].add(row['timestamp'])
    observed = collections.defaultdict(lambda: {'windows': set(), 'port': set(), 'extra': set()})
    with open(args.flow_csv, newline='') as file:
        for row in csv.DictReader(file):
            try:
                h, ts = row['source_host'], row['timestamp']
                if h not in HOSTS or ts not in active[h] or int(row['packet_delta']) <= 0:
                    continue
                entry = observed[h]
                entry['windows'].add(ts)
                if row['destination_port'] == '5006':
                    entry['port'].add(ts)
                if row['destination_ip'] == EXTRA[h]:
                    entry['extra'].add(ts)
            except (KeyError, ValueError, TypeError):
                continue
    print('host,active_windows,windows_with_flow_detail,windows_with_port_5006,windows_with_configured_extra_ip')
    for host in HOSTS:
        result = observed[host]
        print(f"{host},{len(active[host])},{len(result['windows'])},{len(result['port'])},{len(result['extra'])}")
    print('Counts are observed windows, not cycles or simulator random decisions.')
    print('h9 configured extra IP 10.0.0.6 is already a normal target; its count does not prove extra-IP jitter.')
    print('Windows without flow detail or split bursts can undercount coverage; verify both logs are from the same run.')


if __name__ == '__main__':
    main()
