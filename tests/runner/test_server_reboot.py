import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'server/runner'))
import server_reboot as reboot
from runner import Store


class ServerRebootTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.boot = self.root / 'boot'
        self.boot.write_text('original-boot')
        self.store = Store(self.root)
        self.req = dict(version=1, action='submit', id='b'*32,
                        kind='server_reboot', count=2, interval=1)
        self.commands = []
        self.armed = False
        self.fail = False
        self.patches = [patch.object(reboot, 'BOOT', self.boot),
                        patch.object(reboot, 'safe_file', lambda *a: None),
                        patch.object(reboot, 'command', self.command)]
        for p in self.patches: p.start()

    def tearDown(self):
        for p in reversed(self.patches): p.stop()
        self.store.close()
        self.temp.cleanup()

    def command(self, args):
        self.commands.append(args)
        if 'is-active' in args and not self.armed: raise RuntimeError()
        if args[0] == '/usr/bin/systemd-run': self.armed = True
        if args == ['/usr/bin/systemctl', 'reboot'] and self.fail: raise RuntimeError()
        return b''

    def job(self):
        return self.store.request(dict(version=1, action='status', id=self.req['id'], cursor=0))['jobs'][0]

    def start(self):
        self.assertEqual(self.store.request(self.req)['code'], 'ok')
        self.store.tick()

    def test_boot_readback_and_replay_never_reboot_twice(self):
        self.start()
        self.assertEqual(self.job()['checkpoint'], 1)
        self.assertEqual(self.job()['status'], 'running')
        self.store.tick()
        reboot.execute(self.store, self.req['id'])
        reboot.execute(self.store, self.req['id'])
        self.store.request(self.req)
        self.store.tick()
        self.assertEqual(self.job()['status'], 'running')
        self.boot.write_text('new-boot')
        self.store.close()
        self.store = Store(self.root)
        self.store.recover()
        self.store.tick()
        self.assertEqual(self.job()['status'], 'succeeded')
        self.assertEqual(self.job()['checkpoint'], 2)
        self.store.request(self.req)
        reboot.execute(self.store, self.req['id'])
        self.assertEqual(self.commands.count(['/usr/bin/systemctl', 'reboot']), 1)
        self.assertEqual(sum(c[0] == '/usr/bin/systemd-run' for c in self.commands), 1)

    def test_failed_command_is_not_reissued(self):
        self.start()
        self.fail = True
        with self.assertRaises(reboot.RebootError): reboot.execute(self.store, self.req['id'])
        self.store.tick()
        self.assertEqual(self.job()['status'], 'needs_attention')
        reboot.execute(self.store, self.req['id'])
        self.assertEqual(self.commands.count(['/usr/bin/systemctl', 'reboot']), 1)

    def test_expired_unissued_request_cannot_reboot_late(self):
        self.start()
        path = reboot.record_path(self.store, self.req['id'])
        value = json.loads(path.read_text())
        value['created'] = time.monotonic()-181
        reboot.save(path, value)
        with self.assertRaises(reboot.RebootError): reboot.execute(self.store, self.req['id'])
        self.store.tick()
        self.assertEqual(self.job()['status'], 'needs_attention')
        self.assertNotIn(['/usr/bin/systemctl', 'reboot'], self.commands)

    def test_cancel_before_scheduling_has_no_effect(self):
        self.store.request(self.req)
        self.store.request(dict(version=1, action='cancel', id=self.req['id']))
        self.store.tick()
        self.assertEqual(self.job()['status'], 'cancelled')
        self.assertEqual(self.commands, [])

    def test_lost_timer_reply_can_rearm_but_executor_is_one_shot(self):
        self.start()
        self.armed = False
        self.store.tick()
        reboot.execute(self.store, self.req['id'])
        reboot.execute(self.store, self.req['id'])
        self.assertEqual(self.commands.count(['/usr/bin/systemctl', 'reboot']), 1)

    def test_monotonic_clock_immune_to_wall_clock_jumps_and_timeout_marks_failed(self):
        mono = [1000.0]
        wall = [1700000000.0]
        with patch.object(reboot.time, 'monotonic', side_effect=lambda: mono[0]), \
             patch.object(reboot.time, 'time', side_effect=lambda: wall[0]):
            self.start()
            # Jump wall-clock forward by 1 hour while monotonic only advances 10s.
            wall[0] += 3600.0
            mono[0] += 10.0
            # Poll must still succeed (not expired) and execute must issue reboot.
            self.assertEqual(reboot.poll(self.store, self.req), False)
            reboot.execute(self.store, self.req['id'])
            self.assertEqual(self.commands.count(['/usr/bin/systemctl', 'reboot']), 1)

        # Fresh job where execute() times out: must persist failed=True so poll() never re-arms systemd-run.
        store2_dir = self.root / 'store2'
        store2_dir.mkdir()
        store2 = Store(store2_dir)
        self.addCleanup(store2.close)
        req2 = dict(self.req, id='c' * 32)
        self.commands.clear()
        self.armed = False
        mono[0] = 2000.0
        with patch.object(reboot.time, 'monotonic', side_effect=lambda: mono[0]):
            self.assertEqual(store2.request(req2)['code'], 'ok')
            store2.tick()
            # Advance monotonic past 180s expiry, then call execute().
            mono[0] = 2200.0
            with self.assertRaises(reboot.RebootError):
                reboot.execute(store2, req2['id'])
            saved = json.loads(reboot.record_path(store2, req2['id']).read_text())
            self.assertTrue(saved['failed'])
            # Even if monotonic were checked earlier or timer disappeared, poll() must fail and NOT re-arm systemd-run.
            self.armed = False
            mono[0] = 2010.0
            before_runs = sum(c[0] == '/usr/bin/systemd-run' for c in self.commands)
            with self.assertRaises(reboot.RebootError):
                reboot.poll(store2, req2)
            after_runs = sum(c[0] == '/usr/bin/systemd-run' for c in self.commands)
            self.assertEqual(after_runs, before_runs)
