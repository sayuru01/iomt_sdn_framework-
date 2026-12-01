"""Opt-in, source-specific OpenFlow containment; barrier is not rule readback."""
import ipaddress
import json
import os
import time

DROP_PRIORITY = 40000
BARRIER_TIMEOUT_SECONDS = 3.0
INTERNAL_REASONS = frozenset(('PACKET_BURST', 'PORT_SCAN', 'LATERAL_MOVEMENT'))


class Module3Contain:
    def __init__(self, datapaths, log_dir, schedule_timeout):
        self.datapaths = datapaths
        self.schedule_timeout = schedule_timeout
        self.pending = {}
        self.by_xid = {}
        self.active = set()
        self.log_path = os.path.join(log_dir, 'containment_' + time.strftime('%Y%m%d_%H%M%S') + '.jsonl')

    def _record(self, event, status, detail=None, requested_at=None):
        entry = {'request_time': requested_at if requested_at is not None else time.time(), 'recorded_at': time.time(), 'source_ip': event.get('source_ip'),
                 'target_ips': event.get('target_ips', []), 'reason': event.get('reason'),
                 'switch_dpid': event.get('switch_dpid'), 'ingress_port': event.get('ingress_port'),
                 'status': status, 'detail': detail, 'event': event}
        with open(self.log_path, 'a') as log:
            log.write(json.dumps(entry) + '\n')
        print('[containment]', status, entry['source_ip'], detail or '')

    def request(self, event):
        requested_at = time.time()
        reason, source_class = event.get('reason'), event.get('source_class')
        if not ((source_class == 'external' and reason == 'UNAUTHORIZED_EXTERNAL') or
                (source_class == 'internal_known' and reason in INTERNAL_REASONS)):
            return
        ip, dpid, port = event.get('source_ip'), event.get('switch_dpid'), event.get('ingress_port')
        try:
            if ipaddress.ip_address(ip).version != 4 or not isinstance(dpid, int) or not isinstance(port, int) or port <= 0:
                raise ValueError('missing or invalid source/ingress')
        except (ValueError, TypeError):
            self._record(event, 'rejected', 'missing or invalid source/ingress')
            return
        key = (dpid, port, ip)
        if key in self.active or key in self.pending:
            self._record(event, 'duplicate_suppressed')
            return
        dp = self.datapaths.get(dpid)
        if dp is None:
            self._record(event, 'disconnected', 'switch unavailable')
            return
        parser, ofp = dp.ofproto_parser, dp.ofproto
        try:
            match = parser.OFPMatch(in_port=port, eth_type=0x0800, ipv4_src=ip)
            flow = parser.OFPFlowMod(datapath=dp, table_id=0, command=ofp.OFPFC_ADD,
                                     priority=DROP_PRIORITY, match=match, instructions=[],
                                     idle_timeout=0, hard_timeout=0)
            barrier = parser.OFPBarrierRequest(dp)
            dp.set_xid(flow)
            dp.set_xid(barrier)
            self.pending[key] = {'event': event, 'dp': dp, 'flow_xid': flow.xid, 'barrier_xid': barrier.xid, 'requested_at': requested_at}
            self.by_xid[(dpid, flow.xid)] = key
            self.by_xid[(dpid, barrier.xid)] = key
            self._record(event, 'requested', 'sending DROP FlowMod and barrier', requested_at)
            dp.send_msg(flow)
            dp.send_msg(barrier)
            self.schedule_timeout(BARRIER_TIMEOUT_SECONDS, self.timeout, key, dp, barrier.xid)
        except Exception as exc:
            if key in self.pending:
                self._finish(key, 'send_failed', str(exc))
            else:
                self._record(event, 'send_failed', str(exc), requested_at)

    def _finish(self, key, status, detail=None):
        pending = self.pending.pop(key, None)
        if pending is None:
            return
        dpid = key[0]
        self.by_xid.pop((dpid, pending['flow_xid']), None)
        self.by_xid.pop((dpid, pending['barrier_xid']), None)
        if status == 'barrier_confirmed':
            self.active.add(key)
        self._record(pending['event'], status, detail, pending['requested_at'])

    def barrier_reply(self, dp, xid):
        key = self.by_xid.get((dp.id, xid))
        if key in self.pending and self.pending[key]['dp'] is dp and self.pending[key]['barrier_xid'] == xid:
            self._finish(key, 'barrier_confirmed', 'processed without correlated error; no flow readback')

    def switch_error(self, dp, xid, error_type, code):
        key = self.by_xid.get((dp.id, xid))
        if key in self.pending and self.pending[key]['dp'] is dp:
            self._finish(key, 'switch_error', f'type={error_type} code={code}')

    def timeout(self, key, dp, xid):
        if key in self.pending and self.pending[key]['dp'] is dp and self.pending[key]['barrier_xid'] == xid:
            self._finish(key, 'timeout', 'no barrier reply; rule installation unknown')

    def disconnected(self, dp):
        for key, pending in list(self.pending.items()):
            if pending['dp'] is dp:
                self._finish(key, 'disconnected', 'switch disconnected before confirmation')
        self.active = {key for key in self.active if key[0] != dp.id}
