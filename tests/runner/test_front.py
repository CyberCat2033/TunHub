import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'server/runner'))
import front
import runner_inspect
import tt_certificates
from contract import SCHEMA, validate_request
from runner import Store

A, B, C = '203.0.113.5', '198.51.100.7', '2001:db8::10'
R1, R2, T1, V1 = '1' * 32, '2' * 32, '3' * 32, '4' * 32


def route(rid, kind, names, port):
    return dict(id=rid, kind=kind, serverNames=names, port=port)


def payload(groups=(), http=True, acme=0, observed=None, enabled=True):
    if not enabled:
        return dict(enabled=False, observedHash=observed or front.observed(None))
    return dict(enabled=True, observedHash=observed or front.observed(None), http=http, acmePort=acme,
                groups=[dict(address=a, default=d, routes=r) for a, d, r in groups])


class System:
    """systemd, HAProxy and its runtime API as the front module sees them."""

    def __init__(self):
        self.active = self.enabled = False
        self.bound = set()
        self.maps = {}
        self.acls = {}
        self.foreign = []
        self.fail = {}  # command: how many more calls fail
        self.calls = []
        self.installed = None

    def load(self):
        text = front.CONFIG.read_text()
        self.bound = set()
        port = None
        for line in text.splitlines():
            line = line.strip()
            if line.startswith('bind '):
                value = line.split()[1]
                host, port = value.rsplit(':', 1)
                self.bound.add((host.strip('[]'), int(port)))
        self.maps = {str(p): dict(l.split() for l in p.read_text().splitlines()) for p in front.MAPS.glob('*.map')}
        self.acls = {str(p): set(p.read_text().split()) for p in front.MAPS.glob('*.acl')}

    def systemctl(self, *args, check=True):
        self.calls.append(args)
        command = args[0]
        if command == 'is-active':
            return self.active
        if command == 'is-enabled':
            return self.enabled
        if self.fail.get(command, 0):
            self.fail[command] -= 1
            if check:
                raise front.FrontError('front_service_failed')
            return False
        if command in ('reload', 'restart', 'start'):
            self.active = True
            self.load()
        elif command == 'enable':
            self.enabled = True
        elif command == 'disable':
            self.enabled = False
            if '--now' in args:
                self.stop()
        elif command == 'stop':
            self.stop()
        return True

    def stop(self):
        self.active, self.bound, self.maps, self.acls = False, set(), {}, {}

    def listeners(self):
        return ([dict(address=a, port=p, program='front') for a, p in sorted(self.bound)]
                + [dict(address=a, port=p, program=n) for a, p, n in self.foreign])

    def available(self, address, port):
        wild = ('0.0.0.0', '::') if ':' not in address else ('::',)
        return (address, port) not in self.bound and not any(
            p == port and (a == address or a in wild) for a, p, _ in self.foreign)

    def admin(self, command, timeout=5):
        self.calls.append(('admin', command))
        if not self.active:
            raise front.FrontError('front_service_failed')
        words = command.split()
        if words[:2] == ['show', 'map']:
            return ''.join('0x1 %s %s\n' % kv for kv in sorted(self.maps.get(words[2], {}).items())) + '\n'
        if words[:2] == ['add', 'map']:
            self.maps.setdefault(words[2], {})[words[3]] = words[4]
        elif words[:2] == ['del', 'map']:
            self.maps.get(words[2], {}).pop(words[3], None)
        elif words[:2] == ['show', 'acl']:
            return ''.join('0x1 %s\n' % v for v in sorted(self.acls.get(words[2], ()))) + '\n'
        elif words[:2] == ['add', 'acl']:
            self.acls[words[2]].add(words[3])  # Only a file the config loaded.
        elif words[:2] == ['clear', 'acl']:
            self.acls[words[2]].clear()
        return '\n'

    def check(self, path):
        self.calls.append(('check', Path(path).parent.name))
        if self.fail.get('check', 0):
            raise front.FrontError('front_config_failed')
        assert Path(path).exists()

    def install(self, job_id):
        self.installed = job_id
        return True


class FrontTestCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / 'state').mkdir()
        self.store = Store(self.root / 'state')
        self.system = System()
        self.found = [A, B, C]
        self.renewals = []
        self.stack = []
        self.mock(tt_certificates, 'renewal_routes', self.renewals.append)
        etc = self.root / 'etc'
        for name, value in (('ROOT', etc), ('CONFIG', etc / 'haproxy.cfg'), ('MAPS', etc / 'maps'),
                            ('STUB', etc / 'stub.http'), ('UNIT', self.root / 'unit' / front.UNIT_NAME),
                            ('STATE', self.root / 'state' / 'front.json'), ('LOCK', self.root / 'state' / 'front.lock'),
                            ('SETTLE', 0), ('systemctl', self.system.systemctl), ('admin', self.system.admin),
                            ('listeners', self.system.listeners), ('port_available', self.system.available),
                            ('addresses', lambda: list(self.found)), ('version', lambda: (2, 0)),
                            ('install', self.system.install), ('check_config', self.system.check)):
            self.mock(front, name, value)
        (self.root / 'unit').mkdir()

    def mock(self, module, name, value):
        obj = patch.object(module, name, value)
        obj.start()
        self.stack.append(obj)

    def tearDown(self):
        for obj in reversed(self.stack):
            obj.stop()
        self.store.close()
        self.temp.cleanup()

    def state(self):
        response = self.store.request(dict(version=1, action='front_state'))
        self.assertEqual(response['code'], 'ok', response)
        return response['front']

    def plan(self, p):
        return self.store.request(dict(version=1, action='front_plan', payload=json.dumps(p)))

    def submit(self, key, p):
        p = dict(p, observedHash=self.state()['observedHash'])
        planned = self.plan(p)
        self.assertEqual(planned['code'], 'ok', planned)
        req = dict(version=1, action='submit', id=key * 32, kind='front_apply', count=5, interval=1,
                   payload=json.dumps(p), fingerprint=planned['front']['fingerprint'])
        self.assertEqual(self.store.request(req)['code'], 'ok')
        return req

    def finish(self, req, ticks=8):
        for _ in range(ticks):
            self.store.tick()
        return self.store.request(dict(version=1, action='status', id=req['id'], cursor=0))['jobs'][0]

    def apply(self, key, p):
        job = self.finish(self.submit(key, p))
        self.assertEqual(job['status'], 'succeeded', job['events'][-1])
        return job

    def files(self):
        result = {}
        for path in sorted(self.root.rglob('*')):
            if path.is_file() and path.parent.name != 'state' or path.name == 'front.json':
                result[str(path.relative_to(self.root))] = path.read_bytes()
        return result


TWO_GROUPS = payload([
    (A, None, [route(R1, 'reality', ['Shop.Example', 'www.shop.example', ''], 20001),
               route(T1, 'tt', ['tt.example'], 20003)]),
    (B, None, [route(R2, 'reality', ['shop.example'], 20002)]),
], acme=20080)


class ConfigTests(FrontTestCase):
    def render(self, p, foreign=()):
        self.system.foreign = list(foreign)
        p = front.decode(json.dumps(p))
        groups = front.desired(p, self.found, self.system.listeners())
        state = front.state_for(p, groups)
        files = front.render(state)
        acls = {k.name: v.decode() for k, v in files.items() if k.suffix == '.acl'}
        self.assertEqual(len(acls), 2 * front.SLOTS * len(state['bound']['tls']))
        self.assertEqual(set(acls.values()), {''})
        return groups, state, files[front.CONFIG].decode(), {k.name: v.decode() for k, v in files.items() if k.suffix == '.map'}

    def test_groups_per_address_same_sni_on_two_addresses_ipv6_and_port_80(self):
        groups, state, config, maps = self.render(TWO_GROUPS)
        ga, gb, gc = front.group_name(A), front.group_name(B), front.group_name(C)
        self.assertEqual(gc, 'g6_20010db8000000000000000000000010')
        self.assertEqual(sorted(maps), sorted(n + '.map' for n in (ga, gb, gc)))
        # The same SNI on two addresses: two groups, two backends.
        self.assertEqual(maps[ga + '.map'], 'shop.example tunhub_b20001\ntt.example tunhub_b20003\n'
                                            'www.shop.example tunhub_b20001\n')
        self.assertEqual(maps[gb + '.map'], 'shop.example tunhub_b20002\n')
        self.assertEqual(maps[gc + '.map'], '')
        # Old workers left by a reload (long-lived tunnels) end after 30 min.
        self.assertIn('\n    stats timeout 30s\n    hard-stop-after 30m\n\ndefaults\n', config)
        self.assertIn('frontend tls_%s\n    bind 203.0.113.5:443\n    tcp-request inspect-delay 5s\n'
                      '    tcp-request content accept if { req.ssl_hello_type 1 }\n' % ga
                      + ''.join('    use_backend tunhub_p%d if { req.ssl_sni,lower -m str -f %s } { src -f %s }\n'
                                % (n, front.acl_path(A, n, 'sni'), front.acl_path(A, n, 'src')) for n in range(front.SLOTS))
                      + '    use_backend %%[req.ssl_sni,lower,map(%s,tunhub_b20001)]\n'
                        '    default_backend tunhub_b20001\n' % front.map_path(A), config)
        # An address without resources: variant (a), closed after the ClientHello.
        self.assertIn('    bind [2001:db8::10]:443\n', config)
        self.assertIn('map(%s,tunhub_close)]\n    default_backend tunhub_close\n' % front.map_path(C), config)
        self.assertIn('backend tunhub_close\n\n', config)
        self.assertIn('frontend http\n    mode http\n    bind 198.51.100.7:80\n    bind 203.0.113.5:80\n'
                      '    bind [2001:db8::10]:80\n', config)
        self.assertIn('    use_backend tunhub_acme if { path_beg /.well-known/acme-challenge/ }\n', config)
        self.assertIn('backend tunhub_acme\n    mode http\n    timeout server 10s\n    errorfile 503 %s\n'
                      '    server s 127.0.0.1:20080\n' % front.STUB, config)
        for port in (20001, 20002, 20003):
            self.assertIn('backend tunhub_b%d\n    server s 127.0.0.1:%d\n' % (port, port), config)
        self.assertEqual(config.count('server s 127.0.0.1:1 disabled'), front.SLOTS)
        self.assertEqual([g['defaultKind'] for g in groups], ['reality', 'reality', 'close'])
        self.assertEqual(state['bound'], dict(tls=[B, A, C], http=[B, A, C]))

    def test_tt_is_the_default_without_reality_and_a_chosen_default_wins(self):
        p = payload([(A, None, [route(V1, 'tls', ['v.example'], 20004), route(T1, 'tt', ['tt.example'], 20003)])])
        groups, _, config, _ = self.render(p)
        self.assertEqual(groups[1]['defaultKind'], 'tt')
        self.assertIn('default_backend tunhub_b20003', config)
        p = payload([(A, R2, [route(R1, 'reality', ['a.example'], 20001), route(R2, 'reality', ['b.example'], 20002)])])
        groups, _, _, _ = self.render(p)
        self.assertEqual(groups[1]['default'], R2)
        for chosen in (V1, '9' * 32):  # Not a REALITY/TT route; not in the group.
            bad = payload([(A, chosen, [route(V1, 'tls', ['v.example'], 20004)])])
            with self.assertRaises(front.FrontError) as caught:
                self.render(bad)
            self.assertEqual(caught.exception.code, 'invalid')

    def test_without_port_80_and_acme(self):
        _, state, config, _ = self.render(payload([(A, None, [])], http=False))
        self.assertNotIn('frontend http', config)
        self.assertEqual(state['bound']['http'], [])
        _, _, config, _ = self.render(payload([(A, None, [])]))
        self.assertIn('frontend http', config)
        self.assertNotIn('acme', config)

    def test_sni_conflict_inside_a_group_ignores_case_and_covers_every_server_name(self):
        for names in (['SHOP.example'], ['other.example', 'Www.Shop.Example']):
            p = payload([(A, None, [route(R1, 'reality', ['shop.example', 'www.shop.example'], 20001),
                                    route(T1, 'tt', names, 20003)])])
            with self.assertRaises(front.FrontError) as caught:
                self.render(p)
            self.assertEqual(caught.exception.code, 'front_sni_conflict')
        # A route repeating its own name is no conflict.
        self.render(payload([(A, None, [route(R1, 'reality', ['a.example', 'A.example'], 20001)])]))

    def test_a_wildcard_resource_joins_every_group_and_its_names_are_checked_there(self):
        p = payload([('0.0.0.0', None, [route(R1, 'reality', ['shop.example'], 20001)]),
                     (B, None, [route(T1, 'tt', ['tt.example'], 20003)])])
        groups, _, _, maps = self.render(p)
        self.assertIn('shop.example tunhub_b20001', maps[front.group_name(A) + '.map'])
        self.assertIn('shop.example tunhub_b20001', maps[front.group_name(B) + '.map'])
        self.assertEqual(maps[front.group_name(C) + '.map'], '')  # 0.0.0.0 is IPv4 only.
        clash = payload([('::', None, [route(R1, 'reality', ['shop.example'], 20001)]),
                         (C, None, [route(T1, 'tt', ['Shop.Example'], 20003)])])
        with self.assertRaises(front.FrontError) as caught:
            self.render(clash)
        self.assertEqual(caught.exception.code, 'front_sni_conflict')

    def test_foreign_listener_marks_the_address_busy(self):
        groups, state, config, _ = self.render(payload([(A, None, [route(R1, 'reality', ['a.example'], 20001)])]),
                                               foreign=[(B, 443, 'nginx'), ('0.0.0.0', 80, 'haproxy')])
        busy = {g['address']: (g['tls'], g['program']) for g in groups}
        self.assertEqual(busy[B], ('busy', 'nginx'))
        self.assertNotIn('198.51.100.7:443', config)
        self.assertIn('frontend http\n    mode http\n    bind [2001:db8::10]:80\n    timeout', config)
        self.assertEqual(state['busy'], [dict(address=B, port=443, program='nginx'),
                                         dict(address=A, port=80, program='haproxy')])
        with self.assertRaises(front.FrontError) as caught:
            self.render(payload([(B, None, [route(R1, 'reality', ['a.example'], 20001)])]),
                        foreign=[(B, 443, 'nginx')])
        self.assertEqual(caught.exception.code, 'front_port_busy')

    def test_invalid_requests(self):
        def code(p):
            with self.assertRaises(front.FrontError) as caught:
                self.render(p)
            return caught.exception.code
        self.assertEqual(code(payload([('192.0.2.99', None, [])])), 'front_address_missing')
        for bad in (payload([(A, None, [route(R1, 'reality', ['a b'], 20001)])]),
                    payload([(A, None, [route(R1, 'reality', ['a.example'], 80)])]),
                    payload([(A, None, [route(R1, 'reality', ['a.example'], 20001), route(R2, 'tt', ['b.example'], 20001)])]),
                    payload([(A, None, []), (A, None, [])]),
                    payload([('127.0.0.1', None, [])]),
                    payload([(A, None, [])], http=False, acme=20080),
                    payload([(A, None, [route(R1, 'reality', ['a.example'], 20001)])], acme=20001)):
            self.assertEqual(code(bad), 'invalid')


class JobTests(FrontTestCase):
    def test_install_apply_and_state(self):
        job = self.apply('a', TWO_GROUPS)
        self.assertEqual([e['code'] for e in job['events']][-6:],
                         list(front.EVENTS) + ['succeeded'])
        self.assertEqual(self.system.installed, 'a' * 32)
        self.assertTrue(self.system.active and self.system.enabled)
        self.assertIn(('203.0.113.5', 443), self.system.bound)
        self.assertIn(('2001:db8::10', 80), self.system.bound)
        self.assertEqual(front.UNIT.read_text(), front.UNIT_TEXT)
        state = self.state()
        self.assertTrue(state['enabled'] and state['active'] and not state['drift'])
        group = next(g for g in state['groups'] if g['address'] == A)
        self.assertEqual(group['actual'], [['shop.example', 'tunhub_b20001'], ['tt.example', 'tunhub_b20003'],
                                           ['www.shop.example', 'tunhub_b20001']])
        self.assertFalse((self.root / 'state' / ('front-' + 'a' * 32 + '.json')).exists())
        # The staging copy was checked before the real config.
        checks = [c[1] for c in self.system.calls if c[0] == 'check']
        self.assertTrue(checks[0].startswith('.staging-') and checks[-1] == 'etc')
        self.assertFalse(any(p.name.startswith('.staging') for p in front.ROOT.iterdir()))

    def test_reapply_reloads_without_restart(self):
        self.apply('a', TWO_GROUPS)
        self.system.calls.clear()
        changed = payload([(A, None, [route(R1, 'reality', ['shop.example'], 20001)])])
        self.apply('b', changed)
        commands = [c[0] for c in self.system.calls if c[0] in ('reload', 'restart', 'start')]
        self.assertEqual(commands, ['reload'])
        self.assertEqual(self.system.maps[str(front.map_path(B))], {})

    def test_a_stale_plan_is_refused(self):
        req = self.submit('a', TWO_GROUPS)
        self.system.foreign = [(C, 443, 'nginx')]  # Changed between the plan and the job.
        job = self.finish(req)
        self.assertEqual((job['status'], job['events'][-1]['code']), ('failed', 'front_conflict'))
        self.assertFalse(front.ROOT.exists() or front.UNIT.exists() or front.STATE.exists())
        stale = dict(TWO_GROUPS, observedHash='0' * 64)
        self.assertEqual(self.plan(stale)['code'], 'front_conflict')

    def test_every_step_repeats_after_a_crash_between_effect_and_checkpoint(self):
        class Crash(BaseException):
            pass

        def crash(*args, **kwargs):
            raise Crash()
        for crashed in range(front.COUNT):
            with self.subTest(step=crashed):
                if crashed:
                    self.tearDown()
                    self.setUp()
                req = self.submit('c', TWO_GROUPS)
                for _ in range(crashed):
                    self.store.tick()
                with patch.object(self.store, 'checkpoint', crash), self.assertRaises(Crash):
                    front.FrontApply(self.store, req).step(crashed)
                job = self.finish(req)
                self.assertEqual(job['status'], 'succeeded', job['events'][-1])
                self.assertEqual(job['checkpoint'], front.COUNT)
                self.assertFalse(self.state()['drift'])
                self.assertEqual(self.system.bound, {(a, p) for a in (A, B, C) for p in (80, 443)})

    def test_failed_reload_restores_the_previous_front(self):
        self.apply('a', TWO_GROUPS)
        before = self.files()
        maps = dict(self.system.maps)
        self.system.fail['reload'] = 1
        job = self.finish(self.submit('b', payload([(A, None, [])])))
        self.assertEqual((job['status'], job['events'][-1]['code']), ('failed', 'front_service_failed'))
        self.assertEqual(self.files(), before)
        self.assertEqual(self.system.maps, maps)  # The old config was started again.
        self.assertFalse(self.state()['drift'])

    def test_failed_first_start_leaves_nothing(self):
        self.system.fail['restart'] = 1
        job = self.finish(self.submit('a', TWO_GROUPS))
        self.assertEqual((job['status'], job['events'][-1]['code']), ('failed', 'front_service_failed'))
        self.assertFalse(front.ROOT.exists() or front.UNIT.exists() or front.STATE.exists())
        self.assertFalse(self.system.active or self.system.enabled)
        self.assertFalse(self.state()['enabled'])

    def test_invalid_config_changes_no_file(self):
        self.apply('a', TWO_GROUPS)
        before = self.files()
        self.system.fail['check'] = 1
        job = self.finish(self.submit('b', payload([(A, None, [])])))
        self.assertEqual((job['status'], job['events'][-1]['code']), ('failed', 'front_config_failed'))
        self.assertEqual(self.files(), before)
        self.assertTrue(self.system.active)

    def test_failed_rollback_needs_attention(self):
        self.system.fail['restart'] = 1
        self.mock(front, 'remove_files', lambda: (_ for _ in ()).throw(OSError('busy')))
        job = self.finish(self.submit('a', TWO_GROUPS))
        self.assertEqual((job['status'], job['events'][-1]['code']), ('needs_attention', 'front_rollback_failed'))

    def test_cancel_after_the_start_rolls_back(self):
        req = self.submit('a', TWO_GROUPS)
        for _ in range(4):
            self.store.tick()  # Through the start: checkpoint 4 of 5.
        self.assertTrue(self.system.active)
        self.assertEqual(self.store.request(dict(version=1, action='cancel', id=req['id']))['code'], 'ok')
        job = self.finish(req)
        self.assertEqual(job['status'], 'cancelled')
        self.assertFalse(front.ROOT.exists() or front.UNIT.exists() or self.system.active)

    def test_remove_the_front(self):
        self.apply('a', TWO_GROUPS)
        state = self.state()
        self.assertEqual(self.plan(payload(enabled=False, observed=state['observedHash']))['code'], 'front_in_use')
        self.apply('b', payload([(A, None, [])]))
        self.apply('c', payload(enabled=False))
        self.assertFalse(front.ROOT.exists() or front.UNIT.exists() or front.STATE.exists())
        self.assertFalse(self.system.active or self.system.bound)
        self.assertEqual(self.plan(payload(enabled=False))['code'], 'front_missing')
        self.assertIn(('disable', '--now', front.UNIT_NAME), self.system.calls)

    def test_remove_empty_front_resets_renewal_routes(self):
        self.apply('a', payload([(A, None, [])], acme=20080))
        self.renewals.clear()
        self.apply('b', payload(enabled=False))
        self.assertFalse(front.ROOT.exists() or front.UNIT.exists() or front.STATE.exists())
        self.assertFalse(self.system.active or self.system.bound)
        self.assertTrue(self.renewals)
        self.assertEqual(self.renewals[-1], None)

    def test_rollback_remove_empty_front_restores_renewal_routes(self):
        self.apply('a', payload([(A, None, [])], acme=20080))
        before = self.files()
        self.renewals.clear()
        req = self.submit('b', payload(enabled=False))
        for _ in range(4):
            self.store.tick()  # Through checkpoint 3: front removed and renewal routes reset.
        self.assertFalse(self.system.active)
        self.assertEqual(self.renewals, [None])
        self.assertEqual(self.store.request(dict(version=1, action='cancel', id=req['id']))['code'], 'ok')
        job = self.finish(req)
        self.assertEqual(job['status'], 'cancelled')
        self.assertTrue(self.system.active)
        self.assertEqual(self.files(), before)
        self.assertEqual(self.renewals[-1], 20080)

    def test_runtime_route_without_reload_survives_a_reapply_and_expires(self):
        self.apply('a', TWO_GROUPS)
        self.system.calls.clear()
        slot = front.runtime_add(B, 'Probe.Example', 31000, ttl=60, now=1000)
        self.assertEqual(slot, 0)
        self.assertFalse(any(c[0] in ('reload', 'restart') for c in self.system.calls))
        self.assertIn(('admin', 'set server tunhub_p0/s addr 127.0.0.1 port 31000'), self.system.calls)
        self.assertEqual(self.system.maps[str(front.map_path(B))]['probe.example'], 'tunhub_p0')
        with self.assertRaises(front.FrontError) as caught:
            front.runtime_add(B, 'shop.example', 31001)
        self.assertEqual(caught.exception.code, 'front_sni_conflict')
        observed = self.state()['observedHash']
        self.assertFalse(self.state()['drift'])
        # A reapply renders the live route into the map and the slot server.
        with patch.object(front.time, 'time', lambda: 1010):
            self.apply('b', dict(TWO_GROUPS, observedHash=observed))
        self.assertIn('probe.example tunhub_p0', (front.map_path(B)).read_text())
        self.assertIn('backend tunhub_p0\n    server s 127.0.0.1:31000\n', front.CONFIG.read_text())
        self.assertEqual(front.sweep(now=1059), 0)
        self.assertEqual(front.sweep(now=1060), 1)
        self.assertNotIn('probe.example', self.system.maps[str(front.map_path(B))])
        self.assertIn(('admin', 'disable server tunhub_p0/s'), self.system.calls)
        self.assertFalse(front.runtime_remove(B, 'probe.example'))
        front.runtime_add(B, 'probe.example', 31000)
        self.assertTrue(front.runtime_remove(B, 'PROBE.example'))
        self.assertEqual(self.state()['runtime'], [])

    def test_a_route_limited_to_one_source_takes_a_working_sni_without_a_reload(self):
        self.apply('a', TWO_GROUPS)
        maps = {k: dict(v) for k, v in self.system.maps.items()}
        self.system.calls.clear()
        # shop.example is R2's own name on B: only the device takes the route.
        slot = front.runtime_add(B, 'Shop.Example', 31000, ttl=60, now=1000, src='192.0.2.9')
        self.assertEqual(slot, 0)
        self.assertFalse(any(c[0] in ('reload', 'restart') for c in self.system.calls))
        self.assertEqual(self.system.maps, maps)
        sni, src = (str(front.acl_path(B, 0, k)) for k in ('sni', 'src'))
        self.assertEqual((self.system.acls[sni], self.system.acls[src]), ({'shop.example'}, {'192.0.2.9'}))
        # The source goes in before the name: the rule never matches half set.
        adds = [c[1] for c in self.system.calls if c[0] == 'admin' and c[1].startswith('add acl')]
        self.assertEqual(adds, ['add acl %s 192.0.2.9' % src, 'add acl %s shop.example' % sni])
        entry, = self.state()['runtime']
        self.assertEqual(entry['src'], '192.0.2.9')
        self.assertFalse(self.state()['drift'])
        # A repeat after a lost answer finds the live route; a second probe of
        # the same name (any source) is refused; so is a map route of it.
        self.system.calls.clear()
        self.assertEqual(front.runtime_add(B, 'shop.example', 31000, ttl=60, src='192.0.2.9'), 0)
        self.assertFalse(any(c[1].startswith('add ') for c in self.system.calls if c[0] == 'admin'))
        for src_address in ('192.0.2.10', None):
            with self.assertRaises(front.FrontError) as caught:
                front.runtime_add(B, 'shop.example', 31001, src=src_address)
            self.assertEqual(caught.exception.code, 'front_sni_conflict')
        # A reapply renders the live route into the slot's pattern files.
        observed = self.state()['observedHash']
        with patch.object(front.time, 'time', lambda: 1010):
            self.apply('b', dict(TWO_GROUPS, observedHash=observed))
        self.assertEqual(Path(sni).read_text(), 'shop.example\n')
        self.assertEqual(Path(src).read_text(), '192.0.2.9\n')
        self.assertEqual(self.system.acls[src], {'192.0.2.9'})
        # A stale pattern is drift; the route of another port is not removed.
        self.system.acls[str(front.acl_path(A, 1, 'src'))].add('192.0.2.77')
        self.assertTrue(self.state()['drift'])
        self.system.acls[str(front.acl_path(A, 1, 'src'))].clear()
        self.assertFalse(front.runtime_remove(B, 'shop.example', port=31001))
        self.assertEqual(front.sweep(now=1060), 1)
        self.assertEqual((self.system.acls[sni], self.system.acls[src]), (set(), set()))
        self.assertIn(('admin', 'disable server tunhub_p0/s'), self.system.calls)
        self.assertEqual(self.state()['runtime'], [])
        self.assertFalse(self.state()['drift'])
        # IPv6: the device's address in its normal form.
        front.runtime_add(C, 'tt.example', 31002, src='2001:DB8:0:0::99')
        self.assertEqual(self.system.acls[str(front.acl_path(C, 0, 'src'))], {'2001:db8::99'})
        self.assertTrue(front.runtime_remove(C, 'tt.example', port=31002))
        with self.assertRaises(front.FrontError):
            front.runtime_add(B, 'shop.example', 31000, src='not-an-address')

    def test_the_daemon_sweeps_expired_routes_only_where_a_front_exists(self):
        import runner
        runner.sweep_front()
        self.assertFalse(front.LOCK.exists())
        self.apply('a', TWO_GROUPS)
        front.runtime_add(B, 'probe.example', 31000, ttl=1, now=0)
        runner.sweep_front()
        self.assertEqual(self.state()['runtime'], [])

    def test_state_names_what_differs_without_correcting_it(self):
        self.found = [A]
        self.apply('a', payload())
        front.runtime_add(A, 'probe.example', 30000)  # A probe's slot is no hand edit.
        state = self.state()
        self.assertEqual((state['drift'], state['issues'], state['pending']), (False, [], []))
        self.found = [A, B]  # A new public address: the front takes it at its next apply.
        self.assertEqual((self.state()['pending'], self.state()['drift']), ([B], False))
        front.CONFIG.write_text(front.CONFIG.read_text().replace('timeout client 1h', 'timeout client 2h'))
        self.assertEqual(self.state()['issues'], ['config'])
        self.system.stop()
        self.assertEqual(self.state()['issues'], ['inactive', 'config'])
        self.mock(front, 'version', lambda: None)  # The haproxy package was removed.
        state = self.state()
        self.assertEqual((state['issues'], state['drift'], state['installed']), (['package', 'inactive', 'config'], True, False))
        self.assertIn('timeout client 2h', front.CONFIG.read_text())  # Nothing is corrected.
        self.mock(front, 'version', lambda: (2, 0))
        self.apply('b', payload())
        state = self.state()
        self.assertEqual((state['issues'], state['pending'], sorted(front.load()['bound']['tls'])), ([], [], sorted([A, B])))

    def test_config_drift_compares_the_files_with_what_was_written(self):
        self.found = [A]
        self.apply('a', payload())
        self.assertEqual(front.observed(front.load()), front.observed(dict(front.load(), written='other')))
        # A later runner rendering differently: the untouched files are no hand edit.
        rendered = front.render
        self.mock(front, 'render', lambda state, root=None: {
            path: data.replace(b'timeout client 1h', b'timeout client 3h') for path, data in rendered(state, root).items()})
        self.assertEqual(self.state()['issues'], [])
        front.STUB.write_bytes(front.STUB.read_bytes() + b'x')  # A hand edit.
        self.assertEqual(self.state()['issues'], ['config'])
        self.apply('b', payload())  # The next apply writes the new render and its digest.
        self.assertEqual(self.state()['issues'], [])
        self.assertIn('timeout client 3h', front.CONFIG.read_text())

    def test_state_before_any_front_reports_foreign_listeners(self):
        self.system.foreign = [(A, 443, 'nginx'), ('::', 80, 'haproxy')]
        state = self.state()
        self.assertFalse(state['enabled'] or state['active'])
        by = {g['address']: g for g in state['groups']}
        self.assertEqual((by[A]['tls'], by[A]['tlsProgram']), ('busy', 'nginx'))
        self.assertEqual((by[B]['tls'], by[B]['http'], by[B]['httpProgram']), ('free', 'busy', 'haproxy'))
        self.assertEqual(state['foreign'], [dict(address=A, port=443, program='nginx'),
                                            dict(address='::', port=80, program='haproxy')])

    def test_contract(self):
        req = dict(version=1, action='submit', id='a' * 32, kind='front_apply', count=5, interval=1,
                   payload='{}', fingerprint='b' * 64)
        self.assertEqual(validate_request(req), req)
        with self.assertRaises(ValueError):
            validate_request(dict(req, count=3))
        for code in front.CODES + front.EVENTS:
            self.assertIn(code, SCHEMA['events'])
        for code in front.CODES:
            self.assertIn(code, SCHEMA['codes'])


class WebListenerTests(unittest.TestCase):
    SS = '\n'.join([
        'LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=10,fd=3))',
        'LISTEN 0 511 203.0.113.5:443 0.0.0.0:* users:(("nginx",pid=20,fd=6),("nginx",pid=21,fd=6))',
        'LISTEN 0 4096 198.51.100.7:443 0.0.0.0:* users:(("haproxy",pid=30,fd=7))',
        'LISTEN 0 4096 [2001:db8::10]:443 [::]:* users:(("haproxy",pid=40,fd=8))',
        'LISTEN 0 4096 *:80 *:* users:(("caddy",pid=50,fd=9))',
        'LISTEN 0 4096 127.0.0.53%lo:443 0.0.0.0:*',
    ]) + '\n'

    def test_holders_of_the_web_ports(self):
        result = subprocess.CompletedProcess([], 0, self.SS.encode(), b'')
        with patch.object(runner_inspect.subprocess, 'run', lambda *a, **k: result), \
                patch.object(runner_inspect, '_held_by_front', lambda pid: pid == 40):
            found = runner_inspect.web_listeners()
        self.assertEqual(found, [dict(address='127.0.0.53', port=443, program='other'),
                                 dict(address='198.51.100.7', port=443, program='haproxy'),
                                 dict(address='2001:db8::10', port=443, program='front'),
                                 dict(address='203.0.113.5', port=443, program='nginx'),
                                 dict(address='::', port=80, program='other')])

    def test_unreadable_ss_is_no_listener(self):
        def fail(*args, **kwargs):
            raise subprocess.TimeoutExpired('ss', 10)
        with patch.object(runner_inspect.subprocess, 'run', fail):
            self.assertEqual(runner_inspect.web_listeners(), [])


class FrontJoinReconfigureTests(unittest.TestCase):
    def test_front_join_reconfigure_propagates_unit_changed(self):
        import contextlib
        import front_join
        for unit_changed in (True, False):
            with self.subTest(unit_changed=unit_changed):
                start_args = []
                old_state = dict(groups=[], bound=dict(tls=[], http=[]), http=True, acmePort=0)
                new_state = dict(groups=[dict(address='203.0.113.5', routes=[])], bound=dict(tls=['203.0.113.5'], http=[]), http=True, acmePort=0)

                def fake_install_state(state, job_id, mark_unit=None):
                    if unit_changed and mark_unit is not None:
                        mark_unit()

                with patch.object(front, 'lock', contextlib.nullcontext), \
                        patch.object(front, 'load', return_value=old_state), \
                        patch.object(front, 'observed', return_value='0' * 64), \
                        patch.object(front, 'decode', side_effect=lambda raw: json.loads(raw)), \
                        patch.object(front, 'addresses', return_value=['203.0.113.5']), \
                        patch.object(front, 'listeners', return_value=[]), \
                        patch.object(front, 'desired', return_value=[]), \
                        patch.object(front, 'state_for', return_value=new_state), \
                        patch.object(front, 'snapshot', return_value={}), \
                        patch.object(front, 'install_state', side_effect=fake_install_state), \
                        patch.object(front, 'start_or_reload', side_effect=lambda changed: start_args.append(changed)), \
                        patch.object(front, 'confirm'):
                    front_join.reconfigure('tt', 'job-1', lambda state: dict(http=True, acmePort=0, groups=[]))
                self.assertEqual(start_args, [unit_changed])


if __name__ == '__main__':
    unittest.main()
