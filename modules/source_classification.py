"""Classify traffic sources using configured ingress and baseline data."""

import ipaddress
import math


def classify_source(source_ip, switch_dpid, ingress_port, hospital_hosts,
                    baseline_stats, external_ingresses):
    """Return a source class; ingress membership is not source authentication.

    hospital_hosts maps IP addresses to (host_id, dpid, ingress_port).
    external_ingresses contains (dpid, ingress_port) pairs.
    """
    try:
        if ipaddress.ip_address(source_ip).version != 4:
            return 'unclassified'
    except (ValueError, TypeError):
        return 'unclassified'
    ingress = (switch_dpid, ingress_port)
    if ingress in external_ingresses:
        return 'external'
    host = hospital_hosts.get(source_ip)
    if host is None or ingress != (host[1], host[2]):
        return 'unclassified'
    if not isinstance(baseline_stats, dict):
        return 'internal_missing_baseline'
    stats = baseline_stats.get(host[0])
    if not isinstance(stats, dict):
        return 'internal_missing_baseline'
    fields = {
        'packet_delta': ('packets_per_second_mean', 'packets_per_second_sd'),
        'dst_ips': ('mean', 'sd'),
        'dst_ports': ('mean', 'sd'),
    }
    for feature, names in fields.items():
        values = stats.get(feature)
        if not isinstance(values, dict):
            return 'internal_missing_baseline'
        for name in names:
            value = values.get(name)
            if (isinstance(value, bool) or not isinstance(value, (int, float))
                    or not math.isfinite(value) or value < 0):
                return 'internal_missing_baseline'
    return 'internal_known'
