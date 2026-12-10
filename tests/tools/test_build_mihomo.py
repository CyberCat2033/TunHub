"""tool/build_mihomo.py notices(): license files of the linked Go modules.

`go list` is replaced by a fixture: no Go toolchain or network is needed.
"""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tool'))
import build_mihomo  # noqa: E402

TARGET = ('linux', 'amd64', '0', './cmd/worker')


class NoticesTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def module(self, name, files):
        directory = self.root / 'cache' / name
        directory.mkdir(parents=True)
        for file_name, text in files.items():
            (directory / file_name).write_text(text)
        return directory

    def notices(self, modules):
        destination = self.root / 'notices'
        with mock.patch.object(build_mihomo.go_licenses, 'linked_modules', return_value=modules) as linked:
            build_mihomo.notices(destination, TARGET)
        linked.assert_called_once_with([TARGET])
        return destination

    def test_each_module_gets_its_own_license(self):
        toml = self.module('toml', {'COPYING': 'MIT toml', 'README.md': 'not a license'})
        fork = self.module('fork', {'LICENSE': 'BSD fork', 'NOTICE': 'notice fork'})
        destination = self.root / 'notices'
        destination.mkdir()
        (destination / 'stale_LICENSE').write_text('left from an earlier build')
        self.notices({
            'github.com/BurntSushi/toml': ('github.com/BurntSushi/toml', 'v1.0.0', str(toml)),
            'example.org/upstream': ('example.org/fork', 'v0.2.0', str(fork)),
            'github.com/metacubex/chacha': ('github.com/metacubex/chacha', 'v0.1.0', str(self.module('chacha', {}))),
        })
        self.assertEqual((destination / 'github.com_BurntSushi_toml_COPYING').read_text(), 'MIT toml')
        self.assertEqual((destination / 'example.org_upstream_LICENSE').read_text(), 'BSD fork')
        self.assertEqual((destination / 'example.org_upstream_NOTICE').read_text(), 'notice fork')
        override = build_mihomo.go_licenses.OVERRIDES['github.com/metacubex/chacha']
        self.assertEqual((destination / 'github.com_metacubex_chacha_LICENSE').read_bytes(), override.read_bytes())
        self.assertFalse((destination / 'stale_LICENSE').exists())
        self.assertEqual((destination / 'LICENSE').read_bytes(), (ROOT / 'native/mihomo/LICENSE').read_bytes())
        self.assertTrue((destination / 'SOURCE.md').is_file())
        records = json.loads((destination / 'modules.json').read_text())
        self.assertEqual([r['module'] for r in records],
                         ['example.org/upstream', 'github.com/BurntSushi/toml', 'github.com/metacubex/chacha'])
        self.assertEqual(records[0]['replacement'], 'example.org/fork')
        self.assertIsNone(records[1]['replacement'])

    def test_module_without_license_fails(self):
        bare = self.module('bare', {'README.md': 'no license'})
        with self.assertRaises(SystemExit) as raised:
            self.notices({'example.org/bare': ('example.org/bare', 'v1.0.0', str(bare))})
        self.assertIn('example.org/bare', str(raised.exception))


if __name__ == '__main__':
    unittest.main()
