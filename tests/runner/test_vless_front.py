"""VLESS behind the shared TLS front (vless_front): placement, the confirmed
move, the transaction's undo, discovery and the probes' route."""
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'server/runner'))
import front
import vless
import vless_front
from test_front import A, B, C, System
from test_vless import Api, VlessCase, spec
from vless import VlessError, normal, plan, state

W, V1, V2, V3 = '7' * 32, '8' * 32, '9' * 32, 'a' * 32


def resource(rid, listen, sni, port=443):
    return dict(spec(1), id=rid, listen=listen, port=port, endpoint=listen if listen != '0.0.0.0' else A,
                externalPort=port, sni=sni, target=sni + ':443')


class XrayApi(Api):
    """The fake panel; a restart rebinds what Xray holds on 443."""

    def __init__(self, system):
        super().__init__()
        self.system = system

    def call(self, path, data=None):
        result = super().call(path, data)
        if path.endswith('/restartXrayService'):
            self.bind()
        return result

    def bind(self):
        self.system.foreign = [(f, p, n) for f, p, n in self.system.foreign if n != 'xray']
        for row in self.rows:
            if row.get('enable') and row['port'] == 443 and row['listen'] != '127.0.0.1':
                self.system.foreign.append((row['listen'] or '0.0.0.0', 443, 'xray'))


class FrontVlessCase(VlessCase):
    def setUp(self):
        super().setUp()
        self.system = System()
        self.api = XrayApi(self.system)
        self.patches[0].stop()
        self.patches[0] = patch('vless.panel_for', return_value=self.api)
        self.patches[0].start()
        root = Path(self.temp.name) / 'front'
        etc = root / 'etc'
        (root / 'unit').mkdir(parents=True)
        listeners = lambda: [dict(e, program='other' if e['program'] == 'xray' else e['program'])
                             for e in self.system.listeners()]
        for name, value in (('ROOT', etc), ('CONFIG', etc / 'haproxy.cfg'), ('MAPS', etc / 'maps'),
                            ('STUB', etc / 'stub.http'), ('UNIT', root / 'unit' / front.UNIT_NAME),
                            ('STATE', root / 'front.json'), ('LOCK', root / 'front.lock'),
                            ('SETTLE', 0), ('systemctl', self.system.systemctl), ('admin', self.system.admin),
                            ('listeners', listeners), ('port_available', self.system.available),
                            ('addresses', lambda: [A, B, C]), ('version', lambda: (2, 0)),
                            ('install', self.system.install), ('check_config', self.system.check)):
            p = patch.object(front, name, value)
            p.start()
            self.patches.append(p)
        vp = patch.object(vless, 'port_available', self.system.available)
        vp.start()
        self.patches.append(vp)

    def payload(self, *resources, confirm=None):
        p = dict(version=1, workspaceId='a' * 32, panelId='b' * 32, resources=list(resources),
                 users=[dict(id='c' * 32, enabled=True)])
        if confirm is not None:
            p['front'] = confirm
        return p

    def preview(self, p):
        return plan(self.store, dict(id=p['panelId'], payload=json.dumps(p)))

    def apply(self, p, number):
        job = self.finish(self.submit(p, number))
        self.assertEqual(job['status'], 'succeeded', job['events'][-3:])
        self.api.bind()
        return job

    def row(self, rid):
        return next(r for r in self.api.rows if r['remark'].endswith(rid))

    def moved(self):
        """W directly on 0.0.0.0:443, then V1 on A:443 moves it behind a new front."""
        w = resource(W, '0.0.0.0', 'w.example')
        self.assertNotIn('front', self.preview(self.payload(w)))
        self.apply(self.payload(w), 1)
        v1 = resource(V1, A, 'v1.example')
        return w, v1, self.payload(w, v1, confirm=True)


class PlacementTests(FrontVlessCase):
    def test_without_front_a_free_443_stays_direct_byte_for_byte(self):
        p = self.payload(resource(V1, '0.0.0.0', 'v1.example'))
        result = self.preview(p)
        self.assertEqual(set(result), {'fingerprint', 'resources', 'users', 'creates', 'deletes', 'updates'})
        self.apply(p, 1)
        self.assertEqual((self.row(V1)['listen'], self.row(V1)['port']), ('0.0.0.0', 443))
        self.assertFalse(front.STATE.exists())

    def test_a_collision_needs_the_devices_confirmation(self):
        w, v1, _ = self.moved()
        with self.assertRaises(VlessError) as raised:
            self.preview(self.payload(w, v1))  # A device without the shared port.
        self.assertEqual(raised.exception.code, 'vless_port_busy')
        unconfirmed = self.payload(w, v1, confirm=False)
        shown = self.preview(unconfirmed)['front']
        self.assertTrue(shown['required'] and shown['create'] and not shown['install'])
        self.assertEqual(shown['moves'], [dict(id=W, protocol='vless', address='0.0.0.0')])
        job = self.finish(self.submit(unconfirmed, 2))
        self.assertEqual(job['status'], 'failed')
        self.assertIn('vless_port_busy', [e['code'] for e in job['events']])
        self.assertEqual((self.row(W)['listen'], self.row(W)['port']), ('0.0.0.0', 443))
        self.assertFalse(front.STATE.exists())

    def test_confirmed_move_puts_both_behind_the_front_on_every_address(self):
        _, _, p = self.moved()
        restarts = getattr(self.api, 'restarts', 0)
        job = self.apply(p, 2)
        self.assertEqual(self.api.restarts - restarts, 1)  # One Xray restart for the move.
        ports = {rid: self.row(rid)['port'] for rid in (W, V1)}
        for rid in (W, V1):
            self.assertEqual(self.row(rid)['listen'], '127.0.0.1')
            self.assertTrue(front.FRONT_PORTS[0] <= ports[rid] < front.FRONT_PORTS[1])
        saved = front.load()
        self.assertEqual(sorted(saved['bound']['tls']), sorted([A, B, C]))
        self.assertEqual(self.system.maps[str(front.map_path(A))],
                         {'v1.example': 'tunhub_b%d' % ports[V1], 'w.example': 'tunhub_b%d' % ports[W]})
        self.assertEqual(self.system.maps[str(front.map_path(B))], {'w.example': 'tunhub_b%d' % ports[W]})
        self.assertEqual(self.system.maps[str(front.map_path(C))], {})  # 0.0.0.0 covers IPv4 only.
        self.assertTrue(all(r['confirmed'] for r in state(self.store, 'b' * 32)))
        self.assertIn('inbound_not_ready', [e['code'] for e in job['events']])
        self.assertEqual(front.endpoint(ports[V1]), (A, 443))
        self.assertEqual(front.endpoint(ports[W]), (B, 443))  # The first bound IPv4.

    def test_with_a_front_new_resources_go_behind_it_and_sni_is_unique_per_address(self):
        w, v1, p = self.moved()
        self.apply(p, 2)
        v2, v3 = resource(V2, A, 'v2.example'), resource(V3, B, 'v1.example')
        later = self.payload(w, v1, v2, v3)
        shown = self.preview(later)['front']
        self.assertFalse(shown['required'] or shown['moves'])
        self.apply(later, 3)
        self.assertEqual(self.row(V2)['listen'], '127.0.0.1')
        self.assertEqual(set(self.system.maps[str(front.map_path(B))]), {'v1.example', 'w.example'})
        clash = self.payload(w, v1, v2, v3, resource('b' * 32, A, 'V1.Example'))
        with self.assertRaises(VlessError) as raised:
            self.preview(clash)
        self.assertEqual(raised.exception.code, 'front_sni_conflict')
        self.system.foreign.append(('203.0.113.99', 443, 'nginx'))
        with patch.object(front, 'addresses', lambda: [A, B, C, '203.0.113.99']):
            with self.assertRaises(VlessError) as raised:
                self.preview(self.payload(w, v1, v2, v3, resource('b' * 32, '203.0.113.99', 'x.example')))
        self.assertEqual(raised.exception.code, 'front_port_busy')

    def test_deleting_a_backend_removes_its_route_and_keeps_the_front(self):
        w, v1, p = self.moved()
        self.apply(p, 2)
        self.apply(self.payload(w, dict(v1, enabled=False, deleted=True)), 3)
        self.assertEqual(self.system.maps[str(front.map_path(A))], {'w.example': 'tunhub_b%d' % self.row(W)['port']})
        self.apply(self.payload(dict(w, enabled=False, deleted=True), dict(v1, enabled=False, deleted=True)), 4)
        self.assertTrue(self.system.active and front.load()['groups'] == [])  # The last backend keeps the front.

    def test_a_failed_front_puts_rows_and_registry_back(self):
        w, v1, p = self.moved()
        before = copy.deepcopy(self.api.rows)
        registry = state(self.store, 'b' * 32)
        self.system.fail['check'] = 1
        job = self.finish(self.submit(p, 2))
        self.assertEqual(job['status'], 'failed', job['events'][-3:])
        self.assertIn('front_config_failed', [e['code'] for e in job['events']])
        self.assertEqual([normal(r) for r in self.api.rows], [normal(r) for r in before])
        self.assertFalse(front.STATE.exists() or self.system.active)
        self.assertEqual(state(self.store, 'b' * 32), registry)
        resumed = self.store.request(dict(version=1, action='resume', id=job['id']))
        self.assertEqual(resumed['code'], 'conflict')

    def test_cancel_after_a_move_undoes_it(self):
        _, _, p = self.moved()
        req = self.submit(p, 2)
        self.store.tick()
        self.store.tick()  # Step 0 and the first row.
        self.store.request(dict(version=1, action='cancel', id=req['id']))
        job = self.finish(req)
        self.assertEqual(job['status'], 'cancelled', job['events'][-3:])
        self.assertEqual((self.row(W)['listen'], self.row(W)['port']), ('0.0.0.0', 443))
        self.assertEqual([r for r in self.api.rows if r['remark'].endswith(V1)], [])

    def test_hand_moved_backend_is_reported_not_corrected(self):
        _, _, p = self.moved()
        self.apply(p, 2)
        row = self.row(V1)
        row['port'] = 31000
        observed = {r['id']: r for r in state(self.store, 'b' * 32)}
        self.assertFalse(observed[V1]['confirmed'])
        self.assertEqual(observed[V1]['reason'], 'front_moved')
        self.assertEqual(row['port'], 31000)
        panels = [dict(inbounds=[dict(id=1, name='TunHub:%s:%s' % ('a' * 32, V1), listen='127.0.0.1', port=31000),
                                 dict(id=2, name='TunHub:%s:%s' % ('a' * 32, W), listen='127.0.0.1',
                                      port=self.row(W)['port'])])]
        vless_front.discovery(self.store, panels)
        moved, wild = panels[0]['inbounds']
        self.assertEqual((moved['port'], moved['front'].get('drift')), (31000, True))
        self.assertEqual((wild['listen'], wild['port'], wild['front']), ('0.0.0.0', 443, dict(port=self.row(W)['port'])))

    def test_inbound_removal_and_edit_respect_routes(self):
        _, _, p = self.moved()
        self.apply(p, 2)
        port = self.row(V1)['port']
        row = dict(listen='127.0.0.1', port=port)
        self.assertEqual(vless_front.public_port(row), 443)
        import observed_inbounds
        edit = copy.deepcopy(self.row(V1))
        edit['remark'] = 'external'
        with patch('observed_inbounds.command', return_value=b''):
            for patch_value in (dict(port=port + 1), dict(streamSettings=dict(realitySettings=dict(serverNames=['x.example'])))):
                with self.assertRaises(VlessError) as raised:
                    observed_inbounds.preflight(self.store, 'b' * 32, dict(inboundId=edit['id'], observedHash=
                        observed_inbounds.digest(normal(edit)), patch=patch_value), rows=[edit], api=self.api)
                self.assertEqual(raised.exception.code, 'front_in_use')
            observed_inbounds.preflight(self.store, 'b' * 32, dict(inboundId=edit['id'], observedHash=
                observed_inbounds.digest(normal(edit)), patch=dict(remark='renamed')), rows=[edit], api=self.api)
        self.assertTrue(vless_front.drop_routes('e' * 32, {port}))
        self.assertNotIn('v1.example', self.system.maps[str(front.map_path(A))])
        self.assertIsNone(vless_front.public_port(row) if vless_front.backend_route(row) else None)

    def test_adopted_wildcard_inbound_moves_behind_the_front_with_its_foreign_clients(self):
        import base64
        import managed_existing
        stream = dict(network='tcp', security='reality', realitySettings=dict(
            show=False, target='ext.example:443', serverNames=['ext.example'], shortIds=['ab'],
            privateKey=base64.urlsafe_b64encode(b'k' * 32).decode().rstrip('='), settings=dict(publicKey='')))
        foreign = dict(id='11111111-1111-4111-8111-111111111111', email='foreign', enable=True, flow='xtls-rprx-vision')
        self.api.rows.append(dict(id=50, remark='external', enable=True, listen='', port=443, protocol='vless',
                                  expiryTime=0, tag='inbound-443', settings=json.dumps(dict(clients=[foreign], decryption='none')),
                                  streamSettings=json.dumps(stream), sniffing='{}'))
        self.api.bind()
        r = dict(id='e' * 32, name='Imported', enabled=True, deleted=False, endpoint=A, port=443, externalPort=443,
                 transport='tcp', security='reality',
                 adoption=dict(sourceId='50', observedHash='0' * 64, panelId='b' * 32, panelPort=2053))
        probe = self.payload(r)
        r['adoption']['observedHash'] = managed_existing.adapter('vless').snapshot(self.store, probe, r)['fingerprint']
        with patch('vless.command', return_value=b'x' * 44):
            self.apply(self.payload(r), 1)
            p = self.payload(r, resource(V1, A, 'v1.example'), confirm=True)
            self.assertEqual(self.preview(p)['front']['moves'], [dict(id='e' * 32, protocol='vless', address='0.0.0.0')])
            self.apply(p, 2)
        row = next(x for x in self.api.rows if x['id'] == 50)
        self.assertEqual(row['listen'], '127.0.0.1')
        self.assertIn('foreign', [c['email'] for c in normal(row)['settings']['clients']])
        self.assertEqual(self.system.maps[str(front.map_path(B))], {'ext.example': 'tunhub_b%d' % row['port']})
        self.assertTrue(all(x['confirmed'] for x in state(self.store, 'b' * 32)))


if __name__ == '__main__':
    unittest.main()
