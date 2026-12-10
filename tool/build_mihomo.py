#!/usr/bin/env python3
"""Reproducible local native build; outputs and downloaded modules stay out of Git."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

import generate_go_licenses as go_licenses  # tool/ is the script's directory

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / 'native/mihomo'
VERSION = '1.19.34'
REVISION = '0455d0d28c4526937380505153e65a843d8612e8'

def notices(destination, target):
    """License files of the Go modules linked into [target] (GOOS, GOARCH,
    CGO_ENABLED, package), chosen as in tool/generate_go_licenses.py."""
    shutil.rmtree(str(destination), ignore_errors=True)
    destination.mkdir(parents=True)
    records, missing = [], []
    for path, (source, version, directory) in sorted(go_licenses.linked_modules([target]).items()):
        override = go_licenses.OVERRIDES.get(path)
        files = [('LICENSE', override)] if override else [(f.name, f) for f in go_licenses.license_files(directory)]
        if not files:
            missing.append(path)
            continue
        names = []
        for name, file in files:
            names.append(path.replace('/', '_') + '_' + name)
            (destination / names[-1]).write_bytes(file.read_bytes())
        records.append({'module': path, 'version': version,
                        'replacement': source if source != path else None, 'licenses': names})
    if missing:
        raise SystemExit('no license file in: %s' % ', '.join(missing))
    (destination / 'modules.json').write_text(json.dumps(records, indent=2) + '\n')
    (destination / 'SOURCE.md').write_bytes((SOURCE / 'README.md').read_bytes())
    (destination / 'LICENSE').write_bytes((SOURCE / 'LICENSE').read_bytes())  # the wrapper's, named in SOURCE.md


def build(target, output, abi=None, ndk=None):
    env = dict(os.environ)
    env['GOTOOLCHAIN'] = 'local'
    args = ['go', 'build', '-mod=readonly', '-trimpath', '-tags', 'with_gvisor', '-ldflags', '-s -w', '-o', str(output)]
    compiler = ''
    if target == 'android':
        architectures = {'arm64-v8a': ('arm64', 'aarch64-linux-android23'), 'armeabi-v7a': ('arm', 'armv7a-linux-androideabi23'), 'x86_64': ('amd64', 'x86_64-linux-android23')}
        arch, triple = architectures[abi]
        if ndk is None:
            raise SystemExit('--ndk is required for the Android build')
        clang = ndk / 'toolchains/llvm/prebuilt/linux-x86_64/bin' / (triple + '-clang')
        env.update(GOOS='android', GOARCH=arch, CGO_ENABLED='1', CC=str(clang), CGO_LDFLAGS='-Wl,-z,max-page-size=16384')
        if arch == 'arm': env['GOARM'] = '7'
        compiler = subprocess.check_output([str(clang), '--version'], text=True).splitlines()[0]
        args += ['-buildmode=c-shared', './cmd/android']
    else:
        env.update(GOOS=target, GOARCH='amd64', CGO_ENABLED='0')
        args += ['./cmd/worker']
    linked = (env['GOOS'], env['GOARCH'], env['CGO_ENABLED'], args[-1])
    version = subprocess.check_output(['go', 'version'], text=True).strip()
    inputs = hashlib.sha256()
    for path in sorted(SOURCE.rglob('*')):
        if path.is_file(): inputs.update(str(path.relative_to(SOURCE)).encode()); inputs.update(path.read_bytes())
    inputs.update(Path(__file__).read_bytes())
    inputs.update(f'{version}|{compiler}|{target}|{abi}'.encode())
    notices(output.parent / "notices", linked)
    stamp = output.with_suffix(output.suffix + '.json')
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists() and stamp.exists():
        saved = json.loads(stamp.read_text())
        if saved.get('inputHash') == inputs.hexdigest() and saved.get('sha256') == hashlib.sha256(output.read_bytes()).hexdigest():
            print(f'Mihomo {target}/{abi or "x64"}: cached')
            return
    subprocess.run(args, cwd=SOURCE, env=env, check=True)
    record = {'version': VERSION, 'revision': REVISION, 'toolchain': version, 'compiler': compiler,
              'tags': ['with_gvisor'], 'target': target, 'abi': abi, 'inputHash': inputs.hexdigest(),
              'sha256': hashlib.sha256(output.read_bytes()).hexdigest()}
    stamp.write_text(json.dumps(record, indent=2) + '\n')
    print(f'Mihomo {target}/{abi or "x64"}: built')

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', choices=['linux', 'windows', 'android'], required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--abi', choices=['arm64-v8a', 'armeabi-v7a', 'x86_64'])
    parser.add_argument('--ndk', type=Path)
    options = parser.parse_args()
    if options.target == 'android' and not options.abi: parser.error('--abi is required')
    build(options.target, options.output.resolve(), options.abi, options.ndk)
