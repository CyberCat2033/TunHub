"""TrustTunnel behind the shared TLS front (tt_front, front_join): TT and
VLESS on one address:443, server names unique across both, QUIC off, the
transaction's undo, the common exit kept, ACME through the front's port 80."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'server/runner'))
import client_egress
import egress_config
import front
import relay_inbound
import tt
import tt_certificates as cert
import tt_common as common
import tt_front
from test_front import A, B, payload as front_payload
from test_vless_front import V1, V2, W, FrontVlessCase, resource
from tt_common import TtError, split_address, toml_loads

T1, T2 = 'd' * 32, 'e' * 32
TW = 'f' * 32
DOMAINS = {'1' * 32: 'tt.example', '2' * 32: 'v1.example'}
EGRESS = dict(enabled=True, socksPort=10808, ttOriginal={})


def endpoint(rid, listen, cid='1' * 32, quic=False, port=443):
    return dict(id=rid, name='TT', enabled=True, deleted=False, listen=listen, port=port,
                endpoint=listen if listen != '0.0.0.0' else A, externalPort=port, domain=DOMAINS[cid],
                certificateId=cid, quic=quic, ipv6=False, allowPrivate=False, outbound='direct',
                socksAddress='127.0.0.1:1080', rotation=0)


class TtHost:
    """systemd of the TT endpoints: a running one binds its settings file's
    listen_address in the fake system."""

    def __init__(self, system):
        self.system, self.active, self.calls = system, set(), []

    def run(self, argv, data=None, timeout=30, check=True):
        self.calls.append(argv)
        verb, unit = (argv[1:3] + ['', ''])[:2]
        if verb == 'stop':
            self.active.discard(unit)
        elif verb == 'restart':
            self.active.add(unit)
        self.bind()
        return types.SimpleNamespace(returncode=0, stdout=b'')

    def bind(self):
        self.system.foreign = [f for f in self.system.foreign if f[2] != 'tt']
        for unit in self.active:
            rid = unit[len('tunhub-tt@'):-len('.service')]
            host, port = split_address(toml_loads(tt.paths(rid)[0].read_text())['listen_address'])
            self.system.foreign.append((host, port, 'tt'))

    def restarts(self):
        return [c for c in self.calls if c[1:2] == ['restart']]


class FrontTtCase(FrontVlessCase):
    def setUp(self):
        super().setUp()
        root = Path(self.temp.name)
        (root / 'tt').mkdir()
        (root / 'units').mkdir()
        self.host = TtHost(self.system)
        self.egress = None

        def confirmed(saved, probe=True):
            r = saved['spec']
            enabled = r['enabled'] and not r['deleted']
            running = tt.unit_for(r['id']) in self.host.active
            if not tt.intact(saved) or running != enabled:
                return False
            host, port, _ = tt.listens(saved)
            return not enabled or (host, port, 'tt') in self.system.foreign

        def info(cid):
            return dict(id=cid, domain=DOMAINS[cid], fingerprint='f' * 64, pairHash='p')
        values = dict(ROOT=root / 'tt', KEY=root / 'tt/master.key', UNITS=root / 'units',
                      prerequisites=lambda: 'release', active=lambda unit: unit in self.host.active,
                      run=self.host.run, confirmed=confirmed, read=lambda p: Path(p).read_bytes(),
                      available=lambda host, port, quic=False, udp_only=False: self.system.available(host, port),
                      hash_file=lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest() if Path(p).exists() else None,
                      safe_path=lambda p, **k: Path(p))
        patches = [patch.object(tt, k, v) for k, v in values.items()]
        patches += [patch.object(cert, k, v) for k, v in dict(
            certificate_paths=lambda cid: ('/cert', '/key', info(cid)), inspect_pair=lambda *a: info('1' * 32),
            record=info, bind=lambda *a: None, unbind=lambda *a: None, public=lambda r: {},
            move_listener=lambda *a: None).items()]
        patches += [patch.object(common, 'STATE', root), patch.object(client_egress, 'load', lambda: self.egress)]
        for p in patches:
            p.start()
            self.patches.append(p)

    def tt_payload(self, *resources, confirm=None):
        p = dict(version=1, protocol='tt', workspaceId=TW, panelId=TW, resources=list(resources),
                 users=[dict(id='c' * 32, login='alice', enabled=True)])
        if confirm is not None:
            p['front'] = confirm
        return p

    def tt_preview(self, p):
        return tt.plan(self.store, dict(id=TW, payload=json.dumps(p)))

    def tt_submit(self, p, number):
        req = dict(version=1, action='submit', kind='tt_apply', id='%032x' % number, count=len(p['resources']) + 2,
                   interval=1, payload=json.dumps(p), fingerprint=self.tt_preview(p)['fingerprint'])
        self.assertEqual(self.store.request(req)['code'], 'ok')
        return self.finish(req)

    def tt_apply(self, p, number):
        job = self.tt_submit(p, number)
        self.assertEqual(job['status'], 'succeeded', job['events'][-3:])
        return job

    def settings(self, rid):
        return toml_loads(tt.paths(rid)[0].read_text())

    def listen(self, rid):
        vpn = self.settings(rid)
        return split_address(vpn['listen_address']) + ('quic' in vpn['listen_protocols'],)

    def front_map(self, address):
        return self.system.maps.get(str(front.map_path(address)), {})


class TtFrontTests(FrontTtCase):
    def test_without_front_tt_stays_direct_byte_for_byte(self):
        p = self.tt_payload(endpoint(T1, A, quic=True))
        self.assertNotIn('front', self.tt_preview(p))
        self.tt_apply(p, 11)
        self.assertEqual(self.listen(T1), (A, 443, True))
        self.assertNotIn('placed', tt.owned(self.store)[T1])
        self.assertFalse(front.STATE.exists())

    def test_with_a_front_new_tt_goes_behind_it_over_tcp_only(self):
        self.egress = EGRESS  # The common exit stays on the endpoint behind the front.
        self.apply(self.moved()[2], 2)  # VLESS made the front on every address.
        p = self.tt_payload(endpoint(T1, A, quic=True))
        shown = self.tt_preview(p)['front']
        self.assertEqual((shown['required'], shown['create'], shown['moves'], shown['quicOff']), (False, False, [], [T1]))
        self.tt_apply(p, 12)
        port = tt.owned(self.store)[T1]['placed']
        self.assertEqual(self.listen(T1), ('127.0.0.1', port, False))
        self.assertEqual(self.front_map(A)['tt.example'], 'tunhub_b%d' % port)
        self.assertEqual(self.settings(T1)['forward_protocol'], client_egress.forward(10808))
        observed = tt.state(self.store, TW)[0]
        self.assertEqual((observed['confirmed'], observed['front']), (True, dict(port=port)))
        self.assertEqual((observed['spec']['listen'], observed['spec']['port'], observed['spec']['externalPort']), (A, 443, 443))
        # A repeat changes nothing and restarts nothing.
        self.host.calls.clear()
        self.tt_apply(p, 13)
        self.assertEqual(self.host.restarts(), [])

    def test_server_names_are_unique_on_an_address_across_protocols(self):
        self.apply(self.moved()[2], 2)  # V1 serves v1.example on A.
        with self.assertRaises(TtError) as raised:
            self.tt_preview(self.tt_payload(endpoint(T1, A, cid='2' * 32)))
        self.assertEqual(raised.exception.code, 'front_sni_conflict')
        self.assertIn('front', self.tt_preview(self.tt_payload(endpoint(T1, B, cid='2' * 32))))

    def test_new_vless_moves_a_tt_holder_behind_the_front(self):
        self.egress = EGRESS
        self.tt_apply(self.tt_payload(endpoint(T1, A, quic=True)), 11)
        self.assertEqual(self.listen(T1), (A, 443, True))
        v1 = resource(V1, A, 'v1.example')
        with self.assertRaises(Exception) as raised:
            self.preview(self.payload(v1))  # A device without the shared port.
        self.assertEqual(raised.exception.code, 'vless_port_busy')
        shown = self.preview(self.payload(v1, confirm=True))['front']
        self.assertEqual((shown['required'], shown['moves'], shown['quicOff']),
                         (True, [dict(id=T1, protocol='tt', address=A)], [T1]))
        self.apply(self.payload(v1, confirm=True), 2)
        port = tt.owned(self.store)[T1]['placed']
        self.assertEqual(self.listen(T1), ('127.0.0.1', port, False))
        self.assertEqual(self.settings(T1)['forward_protocol'], client_egress.forward(10808))
        self.assertEqual(self.front_map(A), {'tt.example': 'tunhub_b%d' % port,
                                             'v1.example': 'tunhub_b%d' % front.backends(front.load())[V1][1]['port']})
        # TT's own next job writes the same file: no restart, still behind.
        self.host.calls.clear()
        self.tt_apply(self.tt_payload(endpoint(T1, A, quic=True)), 13)
        self.assertEqual(self.host.restarts(), [])

    def test_new_tt_moves_a_vless_holder_behind_the_front(self):
        self.apply(self.payload(resource(V1, '0.0.0.0', 'v1.example')), 1)
        self.assertEqual((self.row(V1)['listen'], self.row(V1)['port']), ('0.0.0.0', 443))
        p = self.tt_payload(endpoint(T1, A))
        with self.assertRaises(TtError) as raised:
            self.tt_preview(p)
        self.assertEqual(raised.exception.code, 'tt_port_busy')
        p['front'] = True
        shown = self.tt_preview(p)['front']
        self.assertEqual((shown['required'], shown['create'], shown['moves']),
                         (True, True, [dict(id=V1, protocol='vless', address='0.0.0.0')]))
        self.tt_apply(p, 12)
        self.api.bind()
        routes = front.backends(front.load())
        self.assertEqual((self.row(V1)['listen'], self.row(V1)['port']), ('127.0.0.1', routes[V1][1]['port']))
        self.assertEqual(self.listen(T1), ('127.0.0.1', routes[T1][1]['port'], False))
        self.assertEqual(sorted(self.front_map(A)), ['tt.example', 'v1.example'])  # The wildcard joins A.
        self.assertTrue(front.load()['http'] and front.load()['acmePort'])  # A new front holds port 80.
        # VLESS's next plan keeps the row behind the front, nothing to move.
        shown = self.preview(self.payload(resource(V1, '0.0.0.0', 'v1.example')))['front']
        self.assertEqual((shown['required'], shown['moves']), (False, []))

    def test_deleting_tt_drops_its_route_and_keeps_the_front(self):
        self.apply(self.moved()[2], 2)
        self.tt_apply(self.tt_payload(endpoint(T1, A)), 12)
        self.tt_apply(self.tt_payload(dict(endpoint(T1, A), enabled=False, deleted=True)), 13)
        self.assertNotIn(T1, front.backends(front.load()))
        self.assertNotIn('tt.example', self.front_map(A))
        self.assertTrue(self.system.active)

    def test_failed_front_puts_tt_vless_and_front_back_keeping_the_exit(self):
        self.egress = EGRESS
        self.tt_apply(self.tt_payload(endpoint(T1, A, quic=True)), 11)
        before = tt.paths(T1)[0].read_bytes()
        record = tt.owned(self.store)[T1]
        self.assertEqual(self.settings(T1)['forward_protocol'], client_egress.forward(10808))
        self.system.fail['check'] = 1
        job = self.submit(self.payload(resource(V1, A, 'v1.example'), confirm=True), 2)
        moved = []
        original = tt_front.move

        def move(store, items):  # The exit stays on the moved endpoint.
            original(store, items)
            moved.append(self.settings(T1)['forward_protocol'])
        with patch.object(tt_front, 'move', move):
            self.assertEqual(self.finish(job)['status'], 'failed')
        self.assertEqual(moved, [client_egress.forward(10808)])
        self.assertEqual(tt.paths(T1)[0].read_bytes(), before)
        self.assertEqual(tt.owned(self.store)[T1], record)
        self.assertEqual(self.listen(T1), (A, 443, True))
        self.assertIn((A, 443, 'tt'), self.system.foreign)
        self.assertEqual(self.api.rows, [])
        self.assertFalse(front.STATE.exists())
        self.assertFalse(self.system.active)

    def test_failed_tt_job_puts_the_vless_row_and_front_back(self):
        self.apply(self.payload(resource(V1, '0.0.0.0', 'v1.example')), 1)
        row = copy.deepcopy(self.row(V1))
        self.system.fail['check'] = 1
        job = self.tt_submit(self.tt_payload(endpoint(T1, A), confirm=True), 12)
        self.assertEqual(job['status'], 'failed')
        self.api.bind()
        self.assertEqual((self.row(V1)['listen'], self.row(V1)['port']), (row['listen'], row['port']))
        self.assertFalse(tt.paths(T1)[0].exists())
        self.assertEqual(tt.owned(self.store), {})
        self.assertFalse(front.STATE.exists())

    def test_an_adopted_endpoint_holds_its_address_and_never_moves(self):
        adopted = dict(endpoint(T2, A), adoption=dict(sourceId='9' * 32))
        found = tt_front.entries(dict(resources=[adopted]), {})[0]
        self.assertEqual((found['listening'], found['route']), (A, None))
        w, v1, p = self.moved()
        self.apply(p, 2)
        # A new VLESS on A would have to move it: a busy port, as without the front.
        with patch.object(tt_front, 'holders', lambda store: [dict(found, id=T2)]):
            with self.assertRaises(Exception) as raised:
                self.preview(self.payload(w, v1, resource(V2, A, 'v2.example')))
        self.assertEqual(raised.exception.code, 'vless_port_busy')

    def test_cancel_after_a_step_undoes_the_move(self):
        self.apply(self.payload(resource(V1, '0.0.0.0', 'v1.example')), 1)
        p = self.tt_payload(endpoint(T1, A), confirm=True)
        req = dict(version=1, action='submit', kind='tt_apply', id='%032x' % 13, count=3, interval=1,
                   payload=json.dumps(p), fingerprint=self.tt_preview(p)['fingerprint'])
        self.store.request(req)
        self.store.tick()
        self.store.tick()  # Step 0 and the endpoint behind the front.
        self.assertEqual(self.listen(T1)[0], '127.0.0.1')
        self.store.request(dict(version=1, action='cancel', id=req['id']))
        self.assertEqual(self.finish(req)['status'], 'cancelled')
        self.assertFalse(tt.paths(T1)[0].exists())
        self.assertEqual((self.row(V1)['listen'], self.row(V1)['port']), ('0.0.0.0', 443))
        self.assertFalse(front.STATE.exists())

    def test_hand_moved_endpoint_is_reported_not_corrected(self):
        self.apply(self.moved()[2], 2)
        self.tt_apply(self.tt_payload(endpoint(T1, A)), 12)
        path = tt.paths(T1)[0]
        port = tt.owned(self.store)[T1]['placed']
        path.write_text(path.read_text().replace('127.0.0.1:%d' % port, '127.0.0.1:%d' % (port + 1)))
        observed = tt.state(self.store, TW)[0]
        self.assertEqual((observed['confirmed'], observed['front']), (False, dict(port=port, drift=True)))
        with self.assertRaises(TtError):
            self.tt_preview(self.tt_payload(endpoint(T1, A)))

    def test_moving_vless_keeps_the_exit_rules_and_the_relay_route(self):
        # The exit's rule catches all client traffic whatever the inbound
        # tags; a relay inbound's route follows its own row only.
        from test_relay_inbound import EXIT
        w, _, p = self.moved()
        self.api.rows.append(dict(id=90, remark='relay', enable=True, listen='127.0.0.1', port=20500,
                                  tag='inbound-20500', protocol='vless', settings='{}', streamSettings='{}'))
        key = relay_inbound.key_for('b' * 32, 90)
        entries = [dict(key=key, panelId='b' * 32, inboundId=90, tag='inbound-20500')]
        template = dict(inbounds=[], outbounds=[dict(protocol='freedom', tag='direct')],
                        routing=dict(rules=[egress_config.relay_rule('inbound-20500', relay_inbound.email_for(key)),
                                            dict(type='field', inboundTag=['inbound-443'], outboundTag='direct')]))
        with patch.object(relay_inbound, 'active', lambda panel, inbound=None: [e for e in entries if inbound in (None, 90)]):
            routes = client_egress.relay_routes(self.api, 'b' * 32)
            egressed, owned = egress_config.configure(template, egress_config.parse_link(EXIT), 1080, 1081, None, routes)
            self.apply(p, 2)
            self.assertEqual(self.row(W)['listen'], '127.0.0.1')
            self.assertEqual(client_egress.relay_routes(self.api, 'b' * 32), routes)
            again, _ = egress_config.configure(egressed, egress_config.parse_link(EXIT), 1080, 1081, owned, routes)
        self.assertEqual(egress_config.direct_rules(egressed), [])
        self.assertEqual(again['routing']['rules'], egressed['routing']['rules'])  # Not stale.


class FrontRemovalTests(FrontTtCase):
    """Removing the shared port: each resource goes back to its own
    address:443 in the front_apply job, or the plan says why it cannot."""

    def setUp(self):
        super().setUp()
        self.renewals = []
        for name, value in (('records', lambda: []), ('renewal_routes', self.renewals.append)):
            p = patch.object(cert, name, value)
            p.start()
            self.patches.append(p)

    def front_state(self):
        return self.store.request(dict(version=1, action='front_state'))['front']

    def front_plan(self, p):
        return self.store.request(dict(version=1, action='front_plan', payload=json.dumps(p)))

    def front_job(self, p, number):
        p = dict(p, observedHash=self.front_state()['observedHash'])
        planned = self.front_plan(p)
        self.assertEqual(planned['code'], 'ok', planned)
        req = dict(version=1, action='submit', id='%032x' % number, kind='front_apply', count=5, interval=1,
                   payload=json.dumps(p), fingerprint=planned['front']['fingerprint'])
        self.assertEqual(self.store.request(req)['code'], 'ok')
        return self.finish(req)

    def separate(self):
        """An empty front, then V1 on A and T1 on B behind it: one each."""
        self.egress = EGRESS
        self.assertEqual(self.front_job(front_payload(acme=20080), 1)['status'], 'succeeded')
        self.apply(self.payload(resource(V1, A, 'v1.example')), 2)
        self.tt_apply(self.tt_payload(endpoint(T1, B)), 3)
        self.assertEqual(sorted(front.backends(front.load())), sorted([V1, T1]))

    def test_removal_returns_vless_and_tt_to_their_addresses(self):
        self.separate()
        removal = self.front_state()['removal']
        self.assertEqual(([r['id'] for r in removal['returns']], removal['crowded'], removal['busy']),
                         (sorted([V1, T1]), [], []))
        planned = self.front_plan(dict(enabled=False, observedHash=self.front_state()['observedHash']))
        self.assertEqual({r['id']: r['address'] for r in planned['front']['returns']}, {V1: A, T1: B})
        job = self.front_job(dict(enabled=False), 4)
        self.assertEqual(job['status'], 'succeeded', job['events'][-3:])
        self.assertEqual((self.row(V1)['listen'], self.row(V1)['port']), (A, 443))
        self.assertEqual(self.listen(T1), (B, 443, False))  # QUIC does not come back by itself.
        self.assertNotIn('placed', tt.owned(self.store)[T1])
        self.assertEqual(self.settings(T1)['forward_protocol'], client_egress.forward(10808))  # The exit stays.
        self.assertIn((A, 443, 'xray'), self.system.foreign)
        self.assertIn((B, 443, 'tt'), self.system.foreign)
        self.assertFalse(self.system.active or front.STATE.exists() or front.ROOT.exists())
        self.assertEqual(self.renewals[-1], None)  # certbot renews on its own port 80.
        # The rows the removal wrote are ours: V1's form moving it onto B
        # (TT's address) merges again instead of a foreign-edit conflict.
        self.assertEqual(self.preview(self.payload(resource(V1, B, 'v1.example'), confirm=False))['front']['moves'],
                         [dict(id=T1, protocol='tt', address=B)])
        # Both are direct resources again: their next jobs change nothing.
        self.assertNotIn('front', self.preview(self.payload(resource(V1, A, 'v1.example'))))
        self.host.calls.clear()
        self.tt_apply(self.tt_payload(endpoint(T1, B)), 5)
        self.assertEqual(self.host.restarts(), [])

    def test_a_direct_holder_moving_onto_a_shared_address_asks_for_the_front(self):
        # V1 holds B:443 directly; its form moves it to A:443, held by TT.
        self.tt_apply(self.tt_payload(endpoint(T1, A)), 1)
        self.apply(self.payload(resource(V1, B, 'v1.example')), 2)
        shown = self.preview(self.payload(resource(V1, A, 'v1.example'), confirm=False))['front']
        self.assertEqual((shown['required'], shown['moves']), (True, [dict(id=T1, protocol='tt', address=A)]))
        self.apply(self.payload(resource(V1, A, 'v1.example'), confirm=True), 3)
        self.assertEqual(sorted(self.front_map(A)), ['tt.example', 'v1.example'])
        self.assertEqual(self.row(V1)['listen'], '127.0.0.1')

    def test_an_adopted_inbound_stays_confirmed_after_the_removal(self):
        # The removal rewrites the adopted row: its saved observation follows,
        # so the next VLESS job takes the row as its own, not a foreign edit.
        import base64
        import managed_existing
        from vless import state
        stream = dict(network='tcp', security='reality', realitySettings=dict(
            show=False, target='ext.example:443', serverNames=['ext.example'], shortIds=['ab'],
            privateKey=base64.urlsafe_b64encode(b'k' * 32).decode().rstrip('='), settings=dict(publicKey='')))
        self.api.rows.append(dict(id=50, remark='external', enable=True, listen='', port=443, protocol='vless',
                                  expiryTime=0, tag='inbound-443', settings=json.dumps(dict(clients=[], decryption='none')),
                                  streamSettings=json.dumps(stream), sniffing='{}'))
        self.api.bind()
        r = dict(id='c' * 32, name='Imported', enabled=True, deleted=False, endpoint=A, port=443, externalPort=443,
                 transport='tcp', security='reality',
                 adoption=dict(sourceId='50', observedHash='0' * 64, panelId='b' * 32, panelPort=2053))
        r['adoption']['observedHash'] = managed_existing.adapter('vless').snapshot(
            self.store, self.payload(r), r)['fingerprint']
        with patch('vless.command', return_value=b'x' * 44):
            self.apply(self.payload(r), 1)
            v1 = resource(V1, A, 'v1.example')
            self.apply(self.payload(r, v1, confirm=True), 2)  # V1 moves it behind a new front.
            self.assertEqual(next(x for x in self.api.rows if x['id'] == 50)['listen'], '127.0.0.1')
            self.apply(self.payload(r, dict(v1, enabled=False, deleted=True)), 3)  # It is alone again.
            self.assertEqual(self.front_job(dict(enabled=False), 4)['status'], 'succeeded')
            self.api.bind()
            row = next(x for x in self.api.rows if x['id'] == 50)
            self.assertEqual((row['listen'], row['port']), ('0.0.0.0', 443))
            self.assertTrue(all(x['confirmed'] for x in state(self.store, 'b' * 32)))
            self.apply(self.payload(dict(r, name='Renamed'), dict(v1, enabled=False, deleted=True)), 5)

    def test_two_resources_in_a_group_keep_the_front(self):
        self.apply(self.moved()[2], 2)  # The wildcard W shares A with V1.
        removal = self.front_state()['removal']
        self.assertEqual(removal['crowded'], [A])
        planned = self.front_plan(dict(enabled=False, observedHash=self.front_state()['observedHash']))
        self.assertEqual(planned['code'], 'front_in_use')

    def test_a_wildcard_resource_alone_returns_to_the_wildcard(self):
        self.assertEqual(self.front_job(front_payload(), 1)['status'], 'succeeded')
        self.apply(self.payload(resource(W, '0.0.0.0', 'w.example')), 2)
        self.assertEqual(self.row(W)['listen'], '127.0.0.1')
        self.assertEqual(self.front_job(dict(enabled=False), 3)['status'], 'succeeded')
        self.assertEqual((self.row(W)['listen'], self.row(W)['port']), ('0.0.0.0', 443))
        self.assertFalse(self.system.active)

    def test_a_failed_return_puts_resources_and_front_back(self):
        self.separate()
        rows, record, state = copy.deepcopy(self.row(V1)), tt.owned(self.store)[T1], front.load()
        original = tt_front.release

        def release(store, items):  # TT is back on B, then the job fails.
            original(store, items)
            raise TtError('tt_failed')
        with patch.object(tt_front, 'release', release):
            job = self.front_job(dict(enabled=False), 4)
        self.assertEqual(job['status'], 'failed')
        self.api.bind()
        self.assertEqual((self.row(V1)['listen'], self.row(V1)['port']), (rows['listen'], rows['port']))
        self.assertEqual(tt.owned(self.store)[T1], record)
        self.assertEqual(self.listen(T1), ('127.0.0.1', record['placed'], False))
        self.assertEqual(front.load(), state)
        self.assertTrue(self.system.active and {(A, 443), (B, 443)} <= self.system.bound)
        self.assertEqual(self.renewals[-1], state['acmePort'])

    def test_removing_a_protocol_drops_its_routes_and_keeps_the_front(self):
        import protocol_remove
        self.separate()
        self.assertFalse(protocol_remove.drop_front_routes('amneziawg', 'a' * 32))
        # The job's last step, as for TT with nothing left to check.
        job = protocol_remove.ProtocolRemoval(self.store, dict(id='b' * 32, protocol='trusttunnel', fingerprint='f'))
        job.directory.mkdir()
        job.record_file.write_text(json.dumps(dict(protocol='trusttunnel', fingerprint='f', paths=[], units=[],
                                                   containers=[], interfaces=[])))
        with patch.object(protocol_remove, 'prune_quarantines', lambda *a, **k: None), \
                patch.object(self.store, 'checkpoint', lambda *a: None):
            job.step(3)
        self.assertEqual(list(front.backends(front.load())), [V1])
        self.assertEqual(tt.owned(self.store), {})
        self.assertTrue(self.system.active)
        self.assertNotIn('tt.example', self.front_map(B))
        self.assertTrue(protocol_remove.drop_front_routes('vless', 'c' * 32))
        self.assertEqual(front.backends(front.load()), {})
        self.assertTrue(self.system.active)  # The front stays without routes.


class AcmeThroughFrontTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.conf = self.base / 'acme' / 'renewal' / 'endpoint.conf'
        self.conf.parent.mkdir(parents=True)
        self.original = ('version = 2.9.0\narchive_dir = /x\n\n# Options used in the renewal process\n'
                         '[renewalparams]\naccount = abc\nauthenticator = standalone\nserver = https://acme\n')
        self.conf.write_text(self.original)
        self.conf.chmod(0o644)

    def state(self, http=True, bound=(A,)):
        return dict(version=1, http=http, acmePort=20080, groups=[], bound=dict(tls=[A], http=list(bound)),
                    busy=[], runtime=[])

    def issue(self, state, available=True):
        calls = []
        with patch.object(cert, 'front_state', lambda: state), patch.object(cert, 'dns_check', lambda p: None), \
                patch.object(cert, 'available', lambda *a, **k: available), patch.object(cert, 'path_for', lambda cid: self.base), \
                patch.object(cert, 'prune_logs', lambda d: None), patch.object(cert, 'read', lambda p: Path(p).read_bytes()), \
                patch.object(cert, 'run', lambda args, **k: calls.append(args) or types.SimpleNamespace(returncode=0)):
            cert.issue(dict(id='1' * 32, domain='tt.example', email=''))
            cert.issue(dict(id='1' * 32, domain='tt.example', email=''), renew=True)
        return calls

    def test_without_front_certbot_binds_port_80_as_before(self):
        calls = self.issue(None)
        self.assertTrue(all('--http-01-port' not in c and '--http-01-address' not in c for c in calls))
        self.assertEqual(self.conf.read_text(), self.original)
        with self.assertRaises(TtError) as raised:
            self.issue(None, available=False)
        self.assertEqual(raised.exception.code, 'tt_acme_port_busy')

    def test_front_on_port_80_routes_the_challenge_and_the_renewal(self):
        calls = self.issue(self.state(), available=False)  # The front holds port 80: no busy port.
        for args in calls:
            self.assertEqual(args[-4:], ['--http-01-address', '127.0.0.1', '--http-01-port', '20080'])
        self.assertIn('--standalone', calls[0])
        self.assertEqual(self.conf.read_text(), self.original.replace(
            '[renewalparams]\n', '[renewalparams]\nhttp01_address = 127.0.0.1\nhttp01_port = 20080\n'))
        self.assertEqual(self.conf.stat().st_mode & 0o777, 0o644)
        # Without the front again: the renewal config goes back.
        self.issue(None)
        self.assertEqual(self.conf.read_text(), self.original)

    def test_a_front_without_port_80_leaves_certbot_on_it(self):
        self.assertIsNone(cert.acme_port(self.state(http=False)))
        self.assertIsNone(cert.acme_port(self.state(bound=())))  # A foreign service holds 80.
        self.assertEqual(cert.acme_port(self.state()), 20080)

    def test_the_plan_names_the_route_through_the_front(self):
        p = dict(id='1' * 32, domain='tt.example', mode='acme', email='')
        values = dict(decode=lambda raw: p, record_path=lambda cid: self.base / 'missing', dns_check=lambda p: [],
                      package_plan=lambda: None, preview_pair=lambda p: None, available=lambda *a, **k: False)
        with patch.multiple(cert, **values):
            with patch.object(cert, 'front_state', lambda: self.state()):
                self.assertTrue(cert.plan(dict(payload='{}'))['acmeFront'])
            with patch.object(cert, 'front_state', lambda: None), self.assertRaises(TtError) as raised:
                cert.plan(dict(payload='{}'))  # Port 80 of a foreign service, no front.
        self.assertEqual(raised.exception.code, 'tt_acme_port_busy')

    def test_a_front_without_port_80_takes_it_for_the_job(self):
        state = dict(self.state(http=False), acmePort=0)
        self.assertEqual(cert.acme_request(state)['http'], True)
        self.assertTrue(cert.acme_request(state)['acmePort'])
        self.assertIsNone(cert.acme_request(self.state()))

    def test_enable_front_and_join_allocate_acme_port_when_http_has_zero(self):
        import tempfile
        import front_join
        from runner import Store
        with tempfile.TemporaryDirectory() as d:
            import test_front
            root = Path(d)
            (root / 'state').mkdir()
            (root / 'unit').mkdir()
            etc = root / 'etc'
            store = Store(root / 'state')
            system = test_front.System()
            patches = [patch.object(front, name, value) for name, value in (
                ('ROOT', etc), ('CONFIG', etc / 'haproxy.cfg'), ('MAPS', etc / 'maps'),
                ('STUB', etc / 'stub.http'), ('UNIT', root / 'unit' / front.UNIT_NAME),
                ('STATE', root / 'state' / 'front.json'), ('LOCK', root / 'state' / 'front.lock'),
                ('SETTLE', 0), ('systemctl', system.systemctl), ('admin', system.admin),
                ('listeners', system.listeners), ('port_available', system.available),
                ('addresses', lambda: [A]), ('version', lambda: (2, 0)),
                ('install', system.install), ('check_config', system.check))]
            for p in patches:
                p.start()
            try:
                # 1. front_apply with http=True, acmePort=0 (as sent by enablePayload()) allocates an ACME port.
                payload = test_front.payload(http=True, acme=0)
                planned = store.request(dict(version=1, action='front_plan', payload=json.dumps(payload)))
                self.assertEqual(planned['code'], 'ok')
                req = dict(version=1, action='submit', id='e' * 32, kind='front_apply', count=5, interval=1,
                           payload=json.dumps(payload), fingerprint=planned['front']['fingerprint'])
                self.assertEqual(store.request(req)['code'], 'ok')
                for _ in range(8):
                    store.tick()
                state = front.load()
                self.assertTrue(state['http'] and state['acmePort'] > 0)
                self.assertEqual(cert.acme_port(state), state['acmePort'])
                # 2. A legacy front.json with http=True and acmePort=0 is also healed by front_join.plan.
                front.save(dict(state, acmePort=0))
                joined = front_join.plan(
                    tt_front.TT,
                    [front_join.entry(T1, 'tt', A, 443, True, False, None, ('tt', ['tt.example']))],
                    lambda: [], set(), {T1})
                self.assertTrue(joined['changed'])
                self.assertTrue(joined['new']['acmePort'] > 0)
            finally:
                for p in reversed(patches):
                    p.stop()
                store.close()


if __name__ == '__main__':
    unittest.main()
