"""Summarize one source's recorded flow observations in fixed time bins.

Timestamps are controller reply/log times, not individual packet timestamps.
Use separately recorded start/end times for normal and pilot attack periods.
"""

import argparse
import csv
import math
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('csv_file', help='flow_observations CSV file')
    parser.add_argument('--source', required=True, help='Source host, for example h10')
    parser.add_argument('--start', required=True, type=float, help='Start timestamp (inclusive)')
    parser.add_argument('--end', required=True, type=float, help='End timestamp (exclusive)')
    parser.add_argument('--window', type=float, default=1.0, help='Bin width in seconds (default: 1)')
    args = parser.parse_args()

    if not all(math.isfinite(x) for x in (args.start, args.end, args.window)) or args.window <= 0 or args.end <= args.start:
        parser.error('start, end and window must be finite; end > start and window > 0')
    count = math.ceil((args.end - args.start) / args.window)
    if count > 100000:
        parser.error('time range has more than 100000 windows')

    bins = {}
    required = {'timestamp', 'source_host', 'destination_ip', 'destination_port', 'packet_delta'}
    with open(args.csv_file, newline='', encoding='utf-8') as file:
        reader = csv.DictReader(file)
        if reader.fieldnames is None or not required.issubset(reader.fieldnames):
            parser.error('CSV is missing required flow-observation columns')
        for line_number, row in enumerate(reader, start=2):
            if row['source_host'] != args.source:
                continue
            try:
                timestamp = float(row['timestamp'])
                packets = int(row['packet_delta'])
                if not math.isfinite(timestamp) or packets < 0:
                    raise ValueError
            except (TypeError, ValueError):
                parser.error(f'invalid timestamp or packet count on line {line_number}')
            if not args.start <= timestamp < args.end:
                continue
            index = int((timestamp - args.start) // args.window)
            data = bins.setdefault(index, {'packets': 0, 'targets': {}})
            target = row['destination_ip']
            target_data = data['targets'].setdefault(target, {'packets': 0, 'ports': set()})
            data['packets'] += packets
            target_data['packets'] += packets
            if row['destination_port']:
                target_data['ports'].add(row['destination_port'])

    writer = csv.writer(sys.stdout)
    writer.writerow(['window_start', 'window_end', 'source_host', 'source_packets',
                     'distinct_target_ips', 'distinct_target_ports', 'target_ip',
                     'target_packets', 'target_distinct_ports'])
    for index in range(count):
        start = args.start + index * args.window
        end = min(start + args.window, args.end)
        data = bins.get(index, {'packets': 0, 'targets': {}})
        targets = data['targets']
        all_ports = set().union(*(target['ports'] for target in targets.values()))
        common = [f'{start:.3f}', f'{end:.3f}', args.source, data['packets'],
                  len(targets), len(all_ports)]
        if not targets:
            writer.writerow(common + ['', 0, 0])
        for target, target_data in sorted(targets.items()):
            writer.writerow(common + [target, target_data['packets'], len(target_data['ports'])])


if __name__ == '__main__':
    main()
