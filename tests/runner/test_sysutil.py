"""The one bounded subprocess call and the shared root-file primitives."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'server/runner'))
import sysutil


class Failure(Exception):
    pass


class RunTests(unittest.TestCase):
    def test_exit_status_maps_to_the_module_error(self):
        with self.assertRaises(Failure):
            sysutil.run([sys.executable, '-c', 'raise SystemExit(3)'], check=True, error=Failure())
        with self.assertRaises(subprocess.CalledProcessError):
            sysutil.run([sys.executable, '-c', 'raise SystemExit(3)'], check=True)
        self.assertEqual(sysutil.run([sys.executable, '-c', 'raise SystemExit(3)']).returncode, 3)

    def test_error_carries_no_program_output(self):
        try:
            sysutil.run([sys.executable, '-c', 'print("secret-token"); raise SystemExit(1)'], check=True, error=Failure('code'))
        except Failure as error:
            self.assertNotIn('secret-token', repr(error))
            self.assertIsNone(error.__cause__)

    def test_output_limit(self):
        with self.assertRaises(Failure):
            sysutil.run([sys.executable, '-c', 'print("x" * 100)'], max_output=10, oversize=Failure())
        self.assertEqual(sysutil.run([sys.executable, '-c', 'print("ok")'], max_output=10).stdout, b'ok\n')

    def test_stdin_is_closed_without_input(self):
        result = sysutil.run([sys.executable, '-c', 'import sys; print(repr(sys.stdin.read()))'], text=True, timeout=10)
        self.assertEqual(result.stdout.strip(), "''")
        self.assertEqual(sysutil.run([sys.executable, '-c', 'import sys; print(sys.stdin.read())'], input=b'in').stdout, b'in\n')

    def test_timeout_is_enforced(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            sysutil.run([sys.executable, '-c', 'import time; time.sleep(5)'], timeout=0.2)

    def test_resolver_answers_from_a_bounded_child(self):
        self.assertTrue(sysutil.resolve('localhost', 80) & {'127.0.0.1', '::1'})
        # A name the resolver refuses (a label over 63 bytes), whatever DNS the host has.
        self.assertIsNone(sysutil.resolve('x' * 64 + '.test', 80))
        from unittest.mock import patch
        for source in ('import time; time.sleep(5)', 'print("not json")', 'print("{}")', 'print("[1]")'):
            with patch.object(sysutil, '_RESOLVE', source):
                self.assertIsNone(sysutil.resolve('localhost', 80, timeout=0.5))

    def test_lock_refuses_a_link(self):
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / 'target'; target.write_text('x')
            link = Path(root) / 'lock'; link.symlink_to(target)
            with self.assertRaises(OSError):
                sysutil.open_lock(link)

    def test_xray_binary_detects_arch_and_is_used_by_modules(self):
        from unittest.mock import patch
        import egress_probe
        import managed_vless
        import observed_inbounds
        with tempfile.TemporaryDirectory() as root:
            panel_dir = Path(root)
            (panel_dir / 'bin').mkdir()
            with patch('platform.machine', return_value='x86_64'):
                self.assertEqual(sysutil.xray_binary(panel_dir), panel_dir / 'bin' / 'xray-linux-amd64')
            with patch('platform.machine', return_value='aarch64'):
                self.assertEqual(sysutil.xray_binary(panel_dir), panel_dir / 'bin' / 'xray-linux-arm64')
            with patch('platform.machine', return_value='arm64'):
                self.assertEqual(sysutil.xray_binary(panel_dir), panel_dir / 'bin' / 'xray-linux-arm64')

            # Modules resolve the arm64 binary on aarch64 rather than hardcoding xray-linux-amd64.
            arm_bin = panel_dir / 'bin' / 'xray-linux-arm64'
            arm_bin.write_bytes(b'arm64')
            with patch('platform.machine', return_value='aarch64'):
                with patch.object(egress_probe, 'BINARY', None):
                    self.assertEqual(egress_probe.xray_path(panel_dir), arm_bin)
                row = dict(id=1, remark='test', listen='0.0.0.0', port=443, protocol='vless', enable=True,
                           settings='{"clients":[]}', streamSettings='{}', sniffing='{}')
                with patch.object(observed_inbounds, 'PANEL', panel_dir), \
                        patch.object(observed_inbounds, 'read', return_value=(None, row)), \
                        patch('vless_front.backend_route', return_value=None), \
                        patch.object(observed_inbounds, 'command') as mock_cmd:
                    observed_inbounds.preflight(None, 'p' * 32, dict(
                        inboundId=1,
                        observedHash=observed_inbounds.digest(observed_inbounds.normal(row)),
                        patch=dict(remark='test2'),
                    ), rows=[row], api=object())
                    self.assertEqual(mock_cmd.call_args.args[0][0], str(arm_bin))
                with patch.object(managed_vless.vless, 'PANEL', panel_dir), \
                        patch.object(managed_vless, 'proxy_fields', return_value=({}, '')), \
                        patch.object(managed_vless.vless, 'command') as mock_cmd:
                    p = dict(panelId='p' * 32, workspaceId='w' * 32, users=[], resources=[])
                    r = dict(id='r' * 32, port=443, enabled=True, deleted=False,
                             transport='tcp', security='none',
                             adoption=dict(sourceId='1', observedHash='a' * 64))
                    current = dict(row=row, fingerprint='a' * 64)
                    managed_vless.build(None, p, r, None, current, preview=True)
                    self.assertEqual(mock_cmd.call_args.args[0][0], str(arm_bin))


if __name__ == '__main__':
    unittest.main()
