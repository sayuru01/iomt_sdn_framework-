"""Shared event format for detection and future authorization policies."""


def make_detection_event(*, source_ip, host_id, target_ips, source_class,
                         reason, timestamp, switch_dpid=None, ingress_port=None,
                         observed_feature=None, observed_value=None, threshold=None):
    return {
        'source_ip': source_ip,
        'host_id': host_id,
        'target_ips': list(target_ips) if target_ips is not None else [],
        'source_class': source_class,
        'reason': reason,
        'timestamp': timestamp,
        'switch_dpid': switch_dpid,
        'ingress_port': ingress_port,
        'observed_feature': observed_feature,
        'observed_value': observed_value,
        'threshold': threshold,
    }
