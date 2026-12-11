#!/usr/bin/env python3
"""Collect the licenses of the Go code linked into the Mihomo core.

The app embeds native/mihomo built for Linux, Windows and Android; their
MIT/BSD/Apache dependencies require shipping their notices. This lists the
modules each release build links (`go list -deps`, same tags as
tool/build_mihomo.py), reads their license files from the module cache and
writes apps/manager/assets/legal/go_licenses.json, which the app shows on its
licenses page. Identical texts are stored once.

  python3 tool/generate_go_licenses.py          write the asset
  python3 tool/generate_go_licenses.py --check  fail if it is stale
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / 'native/mihomo'
OUTPUT = ROOT / 'apps/manager/assets/legal/go_licenses.json'
TAGS = 'with_gvisor'
# (GOOS, GOARCH, CGO_ENABLED, package) as in tool/build_mihomo.py.
TARGETS = (
    ('linux', 'amd64', '0', './cmd/worker'),
    ('windows', 'amd64', '0', './cmd/worker'),
    ('android', 'arm64', '1', './cmd/android'),
    ('android', 'arm', '1', './cmd/android'),
    ('android', 'amd64', '1', './cmd/android'),
)
# Modules that ship no license file: a committed notice with the upstream text.
OVERRIDES = {
    'github.com/metacubex/chacha': ROOT / 'tool/legal/metacubex-chacha.LICENSE',
}
LICENSE_FILE = re.compile(r'^(LICEN[CS]E|COPYING|NOTICE|PATENTS)([._-].*)?$', re.IGNORECASE)


def go(args, env=None, executable='go'):
    result = subprocess.run(
        [executable] + args, cwd=str(MODULE), env=env, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=600, check=False,
    )
    if result.returncode != 0:
        sys.stderr.write(result.stderr.decode('utf-8', 'replace'))
        raise SystemExit('go %s failed' % args[0])
    return result.stdout.decode('utf-8')


def linked_modules(targets=TARGETS, go_bin='go', goroot=None):
    """{module path: (source path, version, directory)} linked into [targets];
    `go list -deps` downloads what the module cache lacks, so every module has
    its directory."""
    modules = {}
    for goos, goarch, cgo, package in targets:
        env = dict(os.environ, GOOS=goos, GOARCH=goarch, CGO_ENABLED=cgo,
                   GOFLAGS='-mod=readonly', GOTOOLCHAIN='local')
        if goroot:
            env['GOROOT'] = goroot
        out = go(['list', '-deps', '-tags', TAGS, '-json=Module', package], env, go_bin)
        for item in _objects(out):
            module = item.get('Module')
            if not module or module.get('Main'):
                continue
            source = module.get('Replace') or module
            modules[module['Path']] = (source.get('Path', module['Path']), source.get('Version', ''), source['Dir'])
    return modules


def _objects(text):
    decoder, index = json.JSONDecoder(), 0
    while True:
        while index < len(text) and text[index].isspace():
            index += 1
        if index >= len(text):
            return
        value, index = decoder.raw_decode(text, index)
        yield value


def license_files(directory):
    root = Path(directory)
    if not root.is_dir():
        return []
    return [root / n for n in sorted(os.listdir(root))
            if LICENSE_FILE.match(n) and (root / n).is_file()]


def license_text(directory):
    parts = [path.read_text(encoding='utf-8', errors='replace').strip() for path in license_files(directory)]
    return '\n\n'.join(p for p in parts if p)


def pinned_go_version():
    for relative, pattern in (
        ('.github/workflows/build.yml', r"^\s*GO_VERSION:\s*['\"]([^'\"]+)['\"]"),
        ('.github/workflows/checks.yml', r"^\s*go-version:\s*['\"]([^'\"]+)['\"]"),
    ):
        path = ROOT / relative
        if path.is_file():
            match = re.search(pattern, path.read_text(encoding='utf-8'), re.M)
            if match:
                return match.group(1)
    raise SystemExit('cannot determine pinned Go version from .github/workflows/')


def resolve_toolchain():
    """Return (goroot, go_bin, stdlib_license), falling back to the pinned
    upstream Go toolchain when a distro Go package strips LICENSE from GOROOT."""
    local_env = dict(os.environ, GOTOOLCHAIN='local')
    info = json.loads(go(['env', '-json', 'GOROOT', 'GOMODCACHE', 'GOHOSTOS', 'GOHOSTARCH'], local_env))
    goroot = info['GOROOT']
    stdlib = license_text(goroot)
    if stdlib:
        return goroot, 'go', stdlib
    version = pinned_go_version()
    go_exe = 'go.exe' if info['GOHOSTOS'] == 'windows' else 'go'
    cached = Path(info['GOMODCACHE']) / 'golang.org' / (
        'toolchain@v0.0.1-go%s.%s-%s' % (version, info['GOHOSTOS'], info['GOHOSTARCH'])
    )
    if cached.is_dir() and (cached / 'bin' / go_exe).is_file():
        stdlib = license_text(cached)
        if stdlib:
            return str(cached), str(cached / 'bin' / go_exe), stdlib
    goroot = go(['env', 'GOROOT'], dict(os.environ, GOTOOLCHAIN='go' + version)).strip()
    stdlib = license_text(goroot)
    if not stdlib:
        raise SystemExit('no license file in GOROOT %s' % goroot)
    candidate = Path(goroot) / 'bin' / go_exe
    return goroot, str(candidate) if candidate.is_file() else 'go', stdlib


def build():
    texts, entries, missing = [], [], []

    def add(name, version, text):
        if text not in texts:
            texts.append(text)
        entries.append({'module': name, 'version': version, 'text': texts.index(text)})

    goroot, go_bin, stdlib = resolve_toolchain()
    add('Go standard library', '', stdlib)
    for path, (source, version, directory) in sorted(linked_modules(go_bin=go_bin, goroot=goroot).items()):
        override = OVERRIDES.get(path)
        text = override.read_text(encoding='utf-8').strip() if override else license_text(directory)
        if not text:
            missing.append(path)
            continue
        name = path if source == path else '%s (%s)' % (path, source)
        add(name, version, text)
    if missing:
        raise SystemExit('no license file in: %s' % ', '.join(missing))
    return json.dumps({'texts': texts, 'modules': entries}, ensure_ascii=False, indent=1) + '\n'


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    content = build()
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_text(encoding='utf-8') != content:
            raise SystemExit('%s is stale: run tool/generate_go_licenses.py' % OUTPUT.relative_to(ROOT))
        print('Go licenses: up to date')
        return
    OUTPUT.write_text(content, encoding='utf-8')
    print('wrote %s' % OUTPUT.relative_to(ROOT))


if __name__ == '__main__':
    main()
