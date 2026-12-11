"""tool/generate_go_licenses.py: upstream toolchain fallback for distro Go."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tool'))
import generate_go_licenses as go_licenses  # noqa: E402


class ResolveToolchainTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def _env_json(self, goroot, modcache):
        return json.dumps({
            'GOROOT': str(goroot),
            'GOMODCACHE': str(modcache),
            'GOHOSTOS': 'linux',
            'GOHOSTARCH': 'amd64',
        })

    def test_uses_local_goroot_when_license_present(self):
        goroot = self.root / 'local-go'
        goroot.mkdir()
        (goroot / 'LICENSE').write_text('BSD Go')
        with mock.patch.object(go_licenses, 'go', return_value=self._env_json(goroot, self.root / 'mod')) as run_go:
            resolved_root, go_bin, stdlib = go_licenses.resolve_toolchain()
        self.assertEqual(resolved_root, str(goroot))
        self.assertEqual(go_bin, 'go')
        self.assertEqual(stdlib, 'BSD Go')
        run_go.assert_called_once()

    def test_falls_back_to_cached_pinned_toolchain_when_distro_goroot_lacks_license(self):
        distro_goroot = self.root / 'distro-go'
        distro_goroot.mkdir()
        modcache = self.root / 'mod'
        version = go_licenses.pinned_go_version()
        cached = modcache / 'golang.org' / ('toolchain@v0.0.1-go%s.linux-amd64' % version)
        (cached / 'bin').mkdir(parents=True)
        (cached / 'bin' / 'go').write_text('')
        (cached / 'LICENSE').write_text('BSD Go')
        (cached / 'PATENTS').write_text('Patents')
        with mock.patch.object(go_licenses, 'go', return_value=self._env_json(distro_goroot, modcache)) as run_go:
            resolved_root, go_bin, stdlib = go_licenses.resolve_toolchain()
        self.assertEqual(resolved_root, str(cached))
        self.assertEqual(go_bin, str(cached / 'bin' / 'go'))
        self.assertEqual(stdlib, 'BSD Go\n\nPatents')
        run_go.assert_called_once()

    def test_falls_back_to_gotoolchain_when_not_cached(self):
        distro_goroot = self.root / 'distro-go'
        distro_goroot.mkdir()
        downloaded = self.root / 'downloaded-go'
        (downloaded / 'bin').mkdir(parents=True)
        (downloaded / 'bin' / 'go').write_text('')
        (downloaded / 'LICENSE').write_text('BSD Go')
        version = go_licenses.pinned_go_version()
        responses = [self._env_json(distro_goroot, self.root / 'empty-mod'), str(downloaded) + '\n']
        with mock.patch.object(go_licenses, 'go', side_effect=responses) as run_go:
            resolved_root, go_bin, stdlib = go_licenses.resolve_toolchain()
        self.assertEqual(resolved_root, str(downloaded))
        self.assertEqual(go_bin, str(downloaded / 'bin' / 'go'))
        self.assertEqual(stdlib, 'BSD Go')
        self.assertEqual(run_go.call_count, 2)
        self.assertEqual(run_go.call_args_list[1][0][1]['GOTOOLCHAIN'], 'go' + version)

    def test_raises_when_even_fallback_goroot_lacks_license(self):
        distro_goroot = self.root / 'distro-go'
        distro_goroot.mkdir()
        empty = self.root / 'still-empty'
        empty.mkdir()
        responses = [self._env_json(distro_goroot, self.root / 'empty-mod'), str(empty)]
        with mock.patch.object(go_licenses, 'go', side_effect=responses):
            with self.assertRaises(SystemExit):
                go_licenses.resolve_toolchain()


if __name__ == '__main__':
    unittest.main()
