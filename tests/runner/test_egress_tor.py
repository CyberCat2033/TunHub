import copy
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'server/runner'))
import client_egress as e
import egress_config as c
import egress_network as n
import egress_probe as p
import egress_tor as t
import relay_inbound as relay
from apt import AptError
from runner import Store

PANEL = 'a' * 32
VLESS_LINK = (
    'vless://11111111-2222-4333-8444-555555555555@exit.example:443'
    '?type=tcp&security=reality&pbk=' + 'a' * 43 + '&sid=abcd&flow=xtls-rprx-vision#Exit'
)


def _ok_result(stdout=b'', returncode=0):
    return type('Result', (), dict(stdout=stdout, returncode=returncode))()


class TorPlatformAndRepoTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_check_platform_accepts_ubuntu_amd64_and_arm64(self):
        os_release = self.root / 'os-release'
        os_release.write_text('ID=ubuntu\nVERSION_CODENAME=noble\n')
        for arch in ('amd64', 'arm64'):
            with patch.object(t, 'OS_RELEASE', os_release), \
                 patch.object(t, '_run', return_value=_ok_result((arch + '\n').encode())):
                self.assertEqual(t.check_platform(), ('noble', arch))

    def test_check_platform_rejects_non_ubuntu_or_bad_arch(self):
        os_release = self.root / 'os-release'
        os_release.write_text('ID=debian\nVERSION_CODENAME=bookworm\n')
        with patch.object(t, 'OS_RELEASE', os_release):
            with self.assertRaises(c.EgressError) as err:
                t.check_platform()
            self.assertEqual(err.exception.code, 'egress_unsupported')

        os_release.write_text('ID=ubuntu\nVERSION_CODENAME=noble\n')
        with patch.object(t, 'OS_RELEASE', os_release), \
             patch.object(t, '_run', return_value=_ok_result(b'riscv64\n')):
            with self.assertRaises(c.EgressError) as err:
                t.check_platform()
            self.assertEqual(err.exception.code, 'egress_unsupported')

    def test_configure_repo_writes_verified_keyring_sources_and_pinning(self):
        keyring_dir = self.root / 'keyrings'
        keyring = keyring_dir / 'tunhub-tor.gpg'
        sources = self.root / 'tunhub-tor.list'
        prefs = self.root / 'tunhub-tor.pref'
        with patch.object(t, 'KEYRING_DIR', keyring_dir), \
             patch.object(t, 'KEYRING', keyring), \
             patch.object(t, 'SOURCES', sources), \
             patch.object(t, 'PREFS', prefs):
            t.configure_repo('noble', 'amd64')
            self.assertEqual(hashlib.sha256(keyring.read_bytes()).hexdigest(), t.KEYRING_SHA256)
            self.assertEqual(
                sources.read_text(),
                'deb [arch=amd64 signed-by=%s] https://deb.torproject.org/torproject.org noble main\n' % keyring,
            )
            pin = prefs.read_text()
            self.assertIn('Pin: release o=TorProject', pin)
            self.assertIn('Pin-Priority: -1', pin)
            self.assertIn('Package: tor deb.torproject.org-keyring', pin)
            self.assertIn('Pin-Priority: 500', pin)

    def test_configure_repo_rejects_corrupted_keyring_sha256(self):
        with patch.object(t, 'KEYRING_SHA256', '0' * 64):
            with self.assertRaises(c.EgressError) as err:
                t.configure_repo('noble', 'amd64')
            self.assertEqual(err.exception.code, 'egress_tor_package_failed')

    def test_install_skips_when_already_present_and_maps_apt_error(self):
        tor_bin = self.root / 'tor'
        sources = self.root / 'tunhub-tor.list'
        tor_bin.write_bytes(b'elf')
        sources.write_text('deb ...\n')
        with patch.object(t, 'check_platform', return_value=('noble', 'amd64')), \
             patch.object(t, 'TOR_BIN', tor_bin), \
             patch.object(t, 'SOURCES', sources):
            self.assertFalse(t.install('1' * 32))

        tor_bin.unlink()
        calls = []
        systemctl_calls = []
        with patch.object(t, 'check_platform', return_value=('noble', 'amd64')), \
             patch.object(t, 'configure_repo') as cfg, \
             patch.object(t, 'TOR_BIN', tor_bin), \
             patch.object(t, 'SOURCES', sources), \
             patch.object(t, '_run', side_effect=lambda argv, **kw: systemctl_calls.append((argv, kw)) or _ok_result(returncode=1)), \
             patch('apt.run', side_effect=lambda args, unit=None: calls.append((args, unit)) or tor_bin.write_bytes(b'elf')):
            self.assertTrue(t.install('1' * 32))
            cfg.assert_called_once_with('noble', 'amd64')
            self.assertEqual(len(calls), 2)
            self.assertIn('tor', calls[1][0])
            self.assertIn('deb.torproject.org-keyring', calls[1][0])
            self.assertEqual(
                [argv for argv, _ in systemctl_calls],
                [
                    [t.SYSTEMCTL, 'disable', '--now', 'tor.service'],
                    [t.SYSTEMCTL, 'disable', '--now', 'tor@default.service'],
                ],
            )
            self.assertTrue(all(kw.get('check') is False and kw.get('timeout') for _, kw in systemctl_calls))

        tor_bin.unlink()
        with patch.object(t, 'check_platform', return_value=('noble', 'amd64')), \
             patch.object(t, 'configure_repo'), \
             patch.object(t, 'TOR_BIN', tor_bin), \
             patch.object(t, 'SOURCES', sources), \
             patch.object(t, '_run') as run_mock, \
             patch('apt.run', side_effect=AptError('apt_failed')):
            with self.assertRaises(c.EgressError) as err:
                t.install('1' * 32)
            self.assertEqual(err.exception.code, 'egress_tor_package_failed')
            run_mock.assert_not_called()

    def test_install_preserves_preexisting_system_tor_service(self):
        tor_bin = self.root / 'tor'
        sources = self.root / 'tunhub-tor.list'
        tor_bin.write_bytes(b'elf')
        calls = []
        with patch.object(t, 'check_platform', return_value=('noble', 'amd64')), \
             patch.object(t, 'configure_repo') as cfg, \
             patch.object(t, 'TOR_BIN', tor_bin), \
             patch.object(t, 'SOURCES', sources), \
             patch.object(t, '_run') as run_mock, \
             patch('apt.run', side_effect=lambda args, unit=None: calls.append((args, unit))):
            self.assertTrue(t.install('1' * 32))
            cfg.assert_called_once_with('noble', 'amd64')
            self.assertEqual(len(calls), 2)
            run_mock.assert_not_called()

        sources.write_text('deb ...\n')
        with patch.object(t, 'check_platform', return_value=('noble', 'amd64')), \
             patch.object(t, 'TOR_BIN', tor_bin), \
             patch.object(t, 'SOURCES', sources), \
             patch.object(t, '_run') as run_mock, \
             patch('apt.run') as apt_mock:
            self.assertFalse(t.install('1' * 32))
            apt_mock.assert_not_called()
            run_mock.assert_not_called()


class TorConfigAndServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_render_torrc_has_all_required_isolation_directives(self):
        text = t.render_torrc(9150, 9151, 9152)
        for line in (
            'DataDirectory /var/lib/tunhub-tor',
            'SocksPort 127.0.0.1:9150 IsolateDestAddr IsolateDestPort IPv6Traffic',
            'DNSPort 127.0.0.1:9151',
            'ControlPort 127.0.0.1:9152',
            'CookieAuthentication 1',
            'ClientOnly 1',
            'ExitRelay 0',
            'BridgeRelay 0',
            'ORPort 0',
            'DirPort 0',
            'AutomapHostsOnResolve 0',
        ):
            self.assertIn(line, text)

    def test_start_and_stop_and_clean_manage_only_tunhub_tor_files(self):
        tor_dir = self.root / 'tunhub-tor'
        config = tor_dir / 'torrc'
        unit = self.root / 'tunhub-tor.service'
        cmds = []
        with patch.object(t, 'ROOT', tor_dir), \
             patch.object(t, 'CONFIG', config), \
             patch.object(t, 'UNIT', unit), \
             patch.object(t, '_run', side_effect=lambda argv, **kw: cmds.append(argv) or _ok_result()):
            t.start(9150, 9151, 9152)
            self.assertTrue(config.is_file())
            self.assertTrue(unit.is_file())
            self.assertIn('--defaults-torrc /dev/null', unit.read_text())
            self.assertIn('StateDirectory=tunhub-tor', unit.read_text())
            self.assertIn('User=debian-tor', unit.read_text())

            t.stop_and_clean()
            self.assertFalse(unit.exists())
            self.assertFalse(config.exists())
            self.assertIn([t.SYSTEMCTL, 'clean', '--what=state', t.UNIT_NAME], cmds)

    def test_start_refuses_foreign_unit(self):
        unit = self.root / 'tunhub-tor.service'
        unit.write_text('[Unit]\nDescription=Foreign unit\n')
        with patch.object(t, 'UNIT', unit), patch.object(t, 'safe_file', lambda *a: None):
            with self.assertRaises(c.EgressError) as err:
                t.start(9150, 9151, 9152)
            self.assertEqual(err.exception.code, 'egress_conflict')


class TorControlPortTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.cookie_path = Path(self.temp.name) / 'control.authcookie'
        self.cookie = b'\xab' * 32
        self.cookie_path.write_bytes(self.cookie)

    def tearDown(self):
        self.temp.cleanup()

    def _serve_control(self, handler):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('127.0.0.1', 0))
        srv.listen(4)
        port = srv.getsockname()[1]
        stop = threading.Event()

        def run():
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    handler(conn)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return port, srv, stop, thread

    def test_bootstrap_progress_and_newnym_over_control_port(self):
        seen = []
        expected_auth = 'AUTHENTICATE ' + self.cookie.hex().upper()

        def handler(conn):
            f = conn.makefile('rwb', buffering=0)
            try:
                auth = f.readline().decode().strip()
                seen.append(auth)
                if auth != expected_auth:
                    f.write(b'515 Bad authentication\r\n')
                    return
                f.write(b'250 OK\r\n')
                cmd = f.readline().decode().strip()
                seen.append(cmd)
                if cmd == 'GETINFO status/bootstrap-phase':
                    f.write(b'250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done"\r\n')
                    f.write(b'250 OK\r\n')
                elif cmd == 'SIGNAL NEWNYM':
                    f.write(b'250 OK\r\n')
                else:
                    f.write(b'510 Unrecognized command\r\n')
            finally:
                f.close()

        port, srv, stop, thread = self._serve_control(handler)
        try:
            with patch.object(t, 'COOKIE', self.cookie_path):
                self.assertEqual(t.bootstrap_progress(port), 100)
                ts = t.newnym(port, last_changed_at=100.0, now=115.0)
                self.assertEqual(ts, 115.0)
                with self.assertRaises(c.EgressError) as err:
                    t.newnym(port, last_changed_at=115.0, now=120.0)
                self.assertEqual(err.exception.code, 'egress_tor_newnym_cooldown')
            self.assertIn('SIGNAL NEWNYM', seen)
        finally:
            stop.set()
            srv.close()
            thread.join(timeout=2)

    def test_control_auth_failure_does_not_leak_cookie(self):
        def handler(conn):
            f = conn.makefile('rwb', buffering=0)
            try:
                f.readline()
                f.write(b'515 Bad authentication secret-upstream\r\n')
            finally:
                f.close()

        port, srv, stop, thread = self._serve_control(handler)
        try:
            with patch.object(t, 'COOKIE', self.cookie_path):
                with self.assertRaises(c.EgressError) as err:
                    t.bootstrap_progress(port)
                self.assertEqual(err.exception.code, 'egress_tor_control_failed')
                self.assertNotIn(self.cookie.hex(), str(err.exception))
                self.assertNotIn('secret-upstream', str(err.exception))
        finally:
            stop.set()
            srv.close()
            thread.join(timeout=2)

    def test_wait_bootstrap_times_out_and_detects_dead_service(self):
        with patch.object(t, 'COOKIE', self.cookie_path), \
             patch.object(t, 'service_active', return_value=True), \
             patch.object(t, 'bootstrap_progress', return_value=45):
            with self.assertRaises(c.EgressError) as err:
                t.wait_bootstrap(9152, timeout=0.05, interval=0.01, sleep=lambda _: time.sleep(0.02))
            self.assertEqual(err.exception.code, 'egress_tor_bootstrap_timeout')

        with patch.object(t, 'service_active', return_value=False):
            with self.assertRaises(c.EgressError) as err:
                t.wait_bootstrap(9152, timeout=1.0)
            self.assertEqual(err.exception.code, 'egress_tor_service_failed')


class TorRoutingAndProbeTests(unittest.TestCase):
    def test_tor_xray_routing_order_relay_priority_udp_blackhole_and_clean_removal(self):
        base = dict(
            api=dict(tag='api'),
            inbounds=[dict(tag='api', listen='127.0.0.1', port=62789, protocol='dokodemo-door')],
            outbounds=[
                dict(tag='direct', protocol='freedom'),
                dict(tag='blocked', protocol='blackhole'),
            ],
            routing=dict(
                domainStrategy='AsIs',
                rules=[
                    dict(type='field', inboundTag=['api'], outboundTag='api'),
                    dict(type='field', domain=['geosite:category-ru'], outboundTag='direct'),
                    dict(type='field', ip=['geoip:private'], outboundTag='blocked'),
                ],
            ),
        )
        relay_key = relay.key_for(PANEL, 7)
        tor_conn = c.tor_connection(9150, 9151)

        # Order 1: Tor egress first, then relay inbound.
        t1, owned1 = c.configure(base, tor_conn, 1080, 1081)
        t1 = relay.configure(t1, relay_key, add='inbound-2053')
        rules = t1['routing']['rules']
        idx_relay = rules.index(relay.rule('inbound-2053', relay_key))
        idx_dns = rules.index(dict(type='field', network='udp', port='53', outboundTag=c.TOR_DNS))
        idx_tcp = rules.index(dict(type='field', network='tcp', outboundTag=c.TAG))
        idx_udp = rules.index(dict(type='field', network='udp', outboundTag=c.BLACKHOLE))
        self.assertLess(idx_relay, idx_dns)
        self.assertLess(idx_dns, idx_tcp)
        self.assertLess(idx_tcp, idx_udp)
        self.assertEqual(c.direct_rules(t1), [])

        # Order 2: relay inbound first, then Tor egress.
        t2 = relay.configure(base, relay_key, add='inbound-2053')
        t2, owned2 = c.configure(t2, tor_conn, 1080, 1081)
        self.assertEqual(t2['routing']['rules'], t1['routing']['rules'])

        # Foreign direct rule ahead of Tor egress is rejected as egress_conflict.
        tampered = copy.deepcopy(t2)
        tampered['routing']['rules'].insert(1, dict(type='field', domain=['leak.example'], outboundTag='direct'))
        self.assertTrue(c.direct_rules(tampered))

        # TOR_DNS outbound must carry explicit finalRules allowing only 127.0.0.1:<dnsPort>.
        tor_dns_out = next(o for o in t2['outbounds'] if o.get('tag') == c.TOR_DNS)
        self.assertEqual(tor_dns_out['settings']['finalRules'], [
            dict(action='allow', ip=['127.0.0.1'], port='9151'),
            dict(action='block'),
        ])
        tampered_dns = copy.deepcopy(t2)
        next(o for o in tampered_dns['outbounds'] if o.get('tag') == c.TOR_DNS)['settings']['finalRules'] = [
            dict(action='allow'),
        ]
        self.assertTrue(c.direct_rules(tampered_dns))

        # Clean removal restores original template (with relay rule moved to end).
        restored, _ = c.configure(t2, None, 1080, 1081, owned2)
        restored = relay.configure(restored, relay_key, remove='inbound-2053', last=True)
        self.assertEqual(restored, base)

    def test_check_tor_probes_tcp_socks_and_direct_udp_dns_without_udp_associate(self):
        socks_cmds = []
        tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp_srv.bind(('127.0.0.1', 0))
        tcp_srv.listen(2)
        socks_port = tcp_srv.getsockname()[1]

        udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_srv.bind(('127.0.0.1', 0))
        dns_port = udp_srv.getsockname()[1]

        def serve_socks():
            conn, _ = tcp_srv.accept()
            with conn:
                conn.recv(3)  # greeting
                conn.sendall(b'\x05\x00')
                hdr = conn.recv(4)
                socks_cmds.append(hdr[1])
                alen = conn.recv(1)[0]
                conn.recv(alen + 2)
                conn.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50')
                conn.recv(1024)
                conn.sendall(b'HTTP/1.1 204 No Content\r\n\r\n')

        def serve_dns():
            data, addr = udp_srv.recvfrom(4096)
            # Valid DNS response with matching nonce, QR=1, RCODE=0, ANCOUNT=1.
            reply = data[:2] + b'\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00' + data[12:]
            udp_srv.sendto(reply, addr)

        th1 = threading.Thread(target=serve_socks, daemon=True)
        th2 = threading.Thread(target=serve_dns, daemon=True)
        th1.start()
        th2.start()
        try:
            res = p.check_tor(socks_port, dns_port, timeout=5)
            self.assertTrue(res['tcp'])
            self.assertFalse(res['udp'])
            self.assertTrue(res['udpDns'])
            self.assertEqual(socks_cmds, [1])  # Only CONNECT (0x01), never UDP ASSOCIATE (0x03).
        finally:
            th1.join(timeout=2)
            th2.join(timeout=2)
            tcp_srv.close()
            udp_srv.close()


class TorTransactionAndRpcTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.config = dict(inbounds=[], outbounds=[dict(tag='direct', protocol='freedom')], routing=dict(rules=[]))
        self.api = object()
        self.tor_active = False
        self.tor_events = []
        self.stack = []
        self.mock(e, 'STATE', self.root / 'state.json')
        self.mock(e, 'safe_file', lambda *a: None)
        self.mock(e, 'panel_for', lambda *a: self.api)
        self.mock(e, 'read_template', lambda api: (copy.deepcopy(self.config), 'https://test.example/'))
        self.mock(e, 'write_template', lambda api, cfg, url: setattr(self, 'config', copy.deepcopy(cfg)))
        self.mock(e, 'restart', lambda api: None)
        self.mock(e, 'inventory', lambda store: dict(interfaces=['awg0'], tt=[]))
        self.mock(e, 'configure_network', lambda info, previous=None: None)
        self.mock(e, 'choose_port', lambda preferred, occupied=(): 1080 if not occupied else 1081)
        self.mock(n, 'check_reservations', lambda *a: None)
        self.mock(n, 'intact', lambda *a: None)
        self.mock(n, 'run', lambda *a: _ok_result(b'[]'))
        self.mock(e, 'resolve', lambda host, port: {'192.0.2.20'})
        self.mock(e.probe, 'validate', lambda *a: None)
        self.mock(e.probe, 'outbound', lambda *a: dict(tcp=True, udp=True, tcpMs=40, checkedAt=1.0))
        self.mock(e.probe, 'check', lambda *a: dict(tcp=True, udp=True, tcpMs=40, checkedAt=1.0))
        self.mock(e.probe, 'check_tor', lambda port, dns: dict(tcp=True, udp=False, udpDns=True, tcpMs=320, checkedAt=2.0))
        self.mock(t, 'check_platform', lambda: ('noble', 'amd64'))
        self.mock(t, 'choose_ports', lambda occupied=(): (9150, 9151, 9152))
        self.mock(t, 'TOR_BIN', self.root / 'missing-tor')
        self.mock(t, 'SOURCES', self.root / 'missing-sources')
        self.mock(t, 'install', lambda jid: self.tor_events.append('install') or True)
        self.mock(t, 'start', self._tor_start)
        self.mock(t, 'stop_and_clean', self._tor_stop)
        self.mock(t, 'service_active', lambda: self.tor_active)
        self.mock(t, 'wait_bootstrap', lambda ctrl: self.tor_events.append('bootstrap') or 100)
        self.mock(t, 'bootstrap_progress', lambda ctrl, timeout=5.0: 100 if self.tor_active else 0)
        self.mock(t, 'newnym', self._tor_newnym)

    def _tor_start(self, s, d, ctrl):
        self.tor_active = True
        self.tor_events.append(('start', s, d, ctrl))

    def _tor_stop(self):
        self.tor_active = False
        self.tor_events.append('stop_and_clean')

    def _tor_newnym(self, ctrl, last_changed_at=0.0):
        now = time.time()
        if last_changed_at and now - last_changed_at < t.NEWNYM_COOLDOWN:
            raise c.EgressError('egress_tor_newnym_cooldown')
        self.tor_events.append(('newnym', ctrl))
        return now

    def mock(self, module, name, value):
        obj = patch.object(module, name, value)
        obj.start()
        self.stack.append(obj)

    def tearDown(self):
        for obj in reversed(self.stack):
            obj.stop()
        self.store.close()
        self.temp.cleanup()

    def submit(self, key, enabled=True, mode='tor', uri=''):
        payload = dict(
            panelId=PANEL,
            enabled=enabled,
            mode=mode,
            uri=uri,
            socksPort=0,
            observedHash=e.public()['observedHash'],
        )
        req = dict(version=1, action='submit', id=key * 32, kind='egress_apply', count=3, interval=1,
                   payload=json.dumps(payload))
        req['fingerprint'] = e.plan(self.store, req)['fingerprint']
        self.assertEqual(self.store.request(req)['code'], 'ok')
        return req

    def finish(self, req):
        for _ in range(5):
            self.store.tick()
        return self.store.request(dict(version=1, action='status', id=req['id'], cursor=0))['jobs'][0]

    def test_enable_tor_check_newnym_cooldown_and_disable(self):
        before = copy.deepcopy(self.config)
        req = self.submit('b', enabled=True, mode='tor')
        job = self.finish(req)
        self.assertEqual(job['status'], 'succeeded')
        event_codes = [ev['code'] for ev in job['events']]
        self.assertIn('egress_tor_installing', event_codes)
        self.assertIn('egress_tor_bootstrapping', event_codes)

        state = e.public()
        self.assertTrue(state['enabled'])
        self.assertEqual(state['mode'], 'tor')
        self.assertTrue(state['tor']['serviceActive'])
        self.assertEqual(state['tor']['bootstrapped'], 100)
        self.assertEqual(state['tor']['socksPort'], 9150)
        self.assertEqual(state['tor']['dnsPort'], 9151)

        # egress_check works for Tor mode.
        checked = self.store.request(dict(version=1, action='egress_check', id=PANEL))
        self.assertEqual(checked['code'], 'ok')
        self.assertTrue(checked['egress']['lastCheck']['udpDns'])

        # Immediate egress_tor_newnym hits 10s cooldown and still returns current egress state.
        cd = self.store.request(dict(version=1, action='egress_tor_newnym'))
        self.assertEqual(cd['code'], 'egress_tor_newnym_cooldown')
        self.assertGreater(cd['egress']['tor']['cooldownSec'], 0)

        # After cooldown elapses, egress_tor_newnym succeeds.
        saved = e.load()
        saved['tor']['circuitChangedAt'] = time.time() - 20.0
        e.save(saved)
        ok = self.store.request(dict(version=1, action='egress_tor_newnym'))
        self.assertEqual(ok['code'], 'ok')
        self.assertIn(('newnym', 9152), self.tor_events)

        # Disable cleans up Tor and restores original template.
        off = self.finish(self.submit('c', enabled=False, mode='tor'))
        self.assertEqual(off['status'], 'succeeded')
        self.assertFalse(self.tor_active)
        self.assertIn('stop_and_clean', self.tor_events)
        self.assertEqual(self.config, before)

        # egress_tor_newnym when disabled returns egress_conflict.
        self.assertEqual(self.store.request(dict(version=1, action='egress_tor_newnym'))['code'], 'egress_conflict')

    def test_direct_transitions_vless_to_tor_and_tor_to_vless_and_rollback(self):
        # VLESS -> Tor keeps ports and activates Tor.
        self.assertEqual(self.finish(self.submit('1', enabled=True, mode='vless', uri=VLESS_LINK))['status'], 'succeeded')
        self.assertEqual(e.public()['mode'], 'vless')
        self.assertEqual(self.finish(self.submit('2', enabled=True, mode='tor'))['status'], 'succeeded')
        self.assertEqual(e.public()['mode'], 'tor')
        self.assertEqual(e.public()['socksPort'], 1080)
        self.assertTrue(self.tor_active)

        # Failed Tor -> VLESS rollback keeps Tor running and restores Tor template.
        req_fail = self.submit('3', enabled=True, mode='vless', uri=VLESS_LINK)
        with patch.object(e.probe, 'check', side_effect=c.EgressError('egress_probe_failed')):
            self.assertEqual(self.finish(req_fail)['status'], 'failed')
        self.assertEqual(e.public()['mode'], 'tor')
        self.assertTrue(self.tor_active)

        # Successful Tor -> VLESS cleans up Tor after switch.
        self.assertEqual(self.finish(self.submit('4', enabled=True, mode='vless', uri=VLESS_LINK))['status'], 'succeeded')
        self.assertEqual(e.public()['mode'], 'vless')
        self.assertFalse(self.tor_active)

    def test_step_zero_bootstrap_failure_cleans_up_tor_without_touching_xray(self):
        before = copy.deepcopy(self.config)
        req = self.submit('5', enabled=True, mode='tor')
        with patch.object(t, 'wait_bootstrap', side_effect=c.EgressError('egress_tor_bootstrap_timeout')):
            job = self.finish(req)
        self.assertEqual(job['status'], 'failed')
        self.assertFalse(self.tor_active)
        self.assertIn('stop_and_clean', self.tor_events)
        self.assertEqual(self.config, before)
        self.assertFalse(e.STATE.exists())

    def test_newnym_rejected_when_job_is_active(self):
        self.assertEqual(self.finish(self.submit('6', enabled=True, mode='tor'))['status'], 'succeeded')
        diag = dict(version=1, action='submit', id='7' * 32, kind='diagnostic', count=2, interval=1)
        self.assertEqual(self.store.request(diag)['code'], 'ok')
        self.assertEqual(self.store.request(dict(version=1, action='egress_tor_newnym'))['code'], 'busy')

    def test_step_zero_start_failure_cleans_up_tor(self):
        before = copy.deepcopy(self.config)
        req = self.submit('8', enabled=True, mode='tor')
        with patch.object(t, 'start', side_effect=c.EgressError('egress_tor_service_failed')):
            job = self.finish(req)
        self.assertEqual(job['status'], 'failed')
        self.assertIn('stop_and_clean', self.tor_events)
        self.assertEqual(self.config, before)
        self.assertFalse(e.STATE.exists())

    def test_step_zero_foreign_unit_conflict_does_not_clean_up(self):
        req = self.submit('9', enabled=True, mode='tor')
        with patch.object(t, 'start', side_effect=c.EgressError('egress_conflict')):
            job = self.finish(req)
        self.assertEqual(job['status'], 'failed')
        self.assertNotIn('stop_and_clean', self.tor_events)

    def test_public_cooldown_survives_backward_clock_jump(self):
        self.assertEqual(self.finish(self.submit('a', enabled=True, mode='tor'))['status'], 'succeeded')
        saved = e.load()
        saved['tor']['circuitChangedAt'] = time.time() + 300.0
        e.save(saved)
        self.assertEqual(e.public()['tor']['cooldownSec'], 0)


class TorUmaskAndClockTests(unittest.TestCase):
    def test_newnym_survives_backward_clock_jump(self):
        with patch.object(t, '_control', return_value=['250 OK']):
            changed = t.newnym(9152, last_changed_at=time.time() + 300.0)
        self.assertLessEqual(changed, time.time())

    def test_directories_keep_0755_under_umask_0077(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'umask-tor'
            keyring_dir = Path(tmp) / 'umask-keyrings'
            old_umask = os.umask(0o077)
            try:
                with patch.object(t, 'KEYRING_DIR', keyring_dir), \
                     patch.object(t, 'KEYRING', keyring_dir / 'tunhub-tor.gpg'), \
                     patch.object(t, 'SOURCES', Path(tmp) / 'tor.list'), \
                     patch.object(t, 'PREFS', Path(tmp) / 'tor.prefs'), \
                     patch.object(t, 'ROOT', root), \
                     patch.object(t, 'CONFIG', root / 'torrc'), \
                     patch.object(t, 'UNIT', Path(tmp) / 'tunhub-tor.service'), \
                     patch.object(t, '_run', return_value=SimpleNamespace(returncode=0, stdout=b'', stderr=b'')), \
                     patch.object(t, 'service_active', return_value=True):
                    t.configure_repo('noble', 'amd64')
                    t.start(9150, 9151, 9152)
                self.assertEqual(keyring_dir.stat().st_mode & 0o777, 0o755)
                self.assertEqual(root.stat().st_mode & 0o777, 0o755)
            finally:
                os.umask(old_umask)


if __name__ == '__main__':
    unittest.main()
