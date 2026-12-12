"""Shared TLS front on TCP 443: one runner-owned HAProxy instance.

The front routes TLS connections by the ClientHello SNI without decrypting
them, one independent group per public address of the server. Everything it
owns is separate from a system HAProxy, whose unit and files stay untouched:

  /etc/systemd/system/tunhub-front.service  master-worker unit (Type=notify)
  /etc/tunhub-front/haproxy.cfg              generated configuration
  /etc/tunhub-front/maps/<group>.map         the SNI map of one address
  /etc/tunhub-front/stub.http                the port 80 answer outside ACME
  /run/tunhub-front/admin.sock               runtime API, root only
  /var/lib/tunhub-runner/front.json          state (STATE below)

Minimum: HAProxy 2.0 (Ubuntu 20.04). Only what 2.0 has is used: the
``req.ssl_hello_type``/``req.ssl_sni`` fetches, the ``lower`` and
``map(<file>,<default>)`` converters, ``errorfile`` for the static answer
(``http-request return`` came in 2.2) and the runtime commands ``show map``,
``add map``, ``del map``, ``show acl``, ``add acl``, ``clear acl``, ``set
server ... addr ... port`` and ``enable`` / ``disable server`` (dynamic
servers came in 2.4).

Map scheme (fixed; later stages and the app rely on it):
- One map file per group, named after the address: ``g4_203_0_113_5`` for
  IPv4, ``g6_<32 hex digits of the full IPv6 address>`` for IPv6.
- Key: the SNI in lower case, matched exactly (``req.ssl_sni,lower``); an
  empty name is never a key. Value: a backend name.
- Backends: ``tunhub_b<port>`` -> 127.0.0.1:<port> (a resource behind the
  front), ``tunhub_close`` without servers (variant (a): the connection is
  accepted and closed after the ClientHello), ``tunhub_p<n>`` runtime slots
  for temporary routes (probes), ``tunhub_acme``/``tunhub_stub`` on port 80.
- The group's default (unknown SNI, no SNI, an SNI HAProxy cannot parse) is
  the map's default argument and the frontend's default_backend.
- A runtime route limited to one source address (a probe with the SNI of a
  route of its group: only the device takes the probe, every other client
  keeps reaching the resource) is no map entry: each frontend has, ahead of
  its map, one rule per slot ``use_backend tunhub_p<n> if`` the SNI is in
  ``<group>.p<n>-sni.acl`` and the source in ``<group>.p<n>-src.acl``. The
  files are empty but for a live route; the runtime API fills and clears
  them (``add acl``/``clear acl``) without a reload.

A ClientHello split into several TLS records is not parsed by HAProxy 2.0
when the SNI is past the first record: such a client takes the group's
default route (REALITY where there is one).

State (front.json, written only by the front_apply job and the runtime
helpers under the front lock):
  version 1; http, acmePort; groups: the requested groups as validated
  (address, default, routes with id/kind/serverNames/port); bound: the
  addresses the front listens on for 443 and 80; busy: addresses left to a
  foreign listener; runtime: temporary routes (address, sni, slot, port,
  expires, and src for a route limited to one source). observedHash covers
  everything but runtime.
"""
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import time

from panel import PanelError, atomic_file, safe_file
from sysutil import open_lock, port_available, run as sysutil_run
from vless import canonical, digest

ROOT = Path('/etc/tunhub-front')
CONFIG = ROOT / 'haproxy.cfg'
MAPS = ROOT / 'maps'
STUB = ROOT / 'stub.http'
SLOT_MARKER = '\nbackend tunhub_p0\n'
UNIT_NAME = 'tunhub-front.service'
UNIT = Path('/etc/systemd/system') / UNIT_NAME
SOCKET = Path('/run/tunhub-front/admin.sock')
STATE_DIR = Path('/var/lib/tunhub-runner')
STATE = STATE_DIR / 'front.json'
LOCK = STATE_DIR / 'front.lock'
HAPROXY = Path('/usr/sbin/haproxy')
SYSTEMCTL = '/usr/bin/systemctl'
TLS_PORT, HTTP_PORT = 443, 80
MINIMUM = (2, 0)
COUNT = 5
EVENTS = ('front_preparing', 'front_installing', 'front_configuring', 'front_applying', 'front_checking')
KINDS = ('reality', 'tls', 'tt')
DEFAULT_KINDS = ('reality', 'tt')  # In this order when the app names no default.
MAX_ADDRESSES = 64
MAX_ROUTES = 64
MAX_NAMES = 32
SLOTS = 4  # Runtime route backends (tunhub_p0..3).
RUNTIME_TTL = 180
# Internal loopback ports of resources behind the front: random like the probe
# range (connectivity_probe.TARGET_PORTS) but below the kernel's ephemeral
# range, so no outgoing connection holds one when a backend (re)binds it.
FRONT_PORTS = (20000, 32768)
LOCK_WAIT = 30
SETTLE = 15  # Seconds a reload or start has to show the new listeners and maps.
CLOSE, STUB_BACKEND, ACME_BACKEND = 'tunhub_close', 'tunhub_stub', 'tunhub_acme'
NAME = re.compile(r'[a-z0-9_]([a-z0-9_.-]{0,251}[a-z0-9_])?')
# Interfaces whose addresses are not where clients reach the server.
SKIP_KINDS = ('wireguard', 'amneziawg', 'tun', 'veth', 'ipip', 'gre', 'gretap', 'sit', 'ip6tnl', 'ip6gre',
              'vti', 'vti6', 'vxlan', 'geneve')
SKIP_PREFIXES = ('lo', 'docker', 'br-', 'virbr', 'veth')
CODES = ('front_conflict', 'front_sni_conflict', 'front_address_missing', 'front_port_busy', 'front_in_use',
         'front_missing', 'front_unsupported', 'front_package_failed', 'front_config_failed',
         'front_service_failed', 'front_rollback_failed', 'front_busy', 'front_failed')

UNIT_TEXT = '''# Generated by the TunHub runner; changes are overwritten.
[Unit]
Description=TunHub shared TLS front (HAProxy)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=notify
Environment=CONFIG=/etc/tunhub-front/haproxy.cfg PIDFILE=/run/tunhub-front/haproxy.pid
ExecStartPre=/usr/sbin/haproxy -f $CONFIG -c -q
ExecStart=/usr/sbin/haproxy -Ws -f $CONFIG -p $PIDFILE
ExecReload=/usr/sbin/haproxy -f $CONFIG -c -q
ExecReload=/bin/kill -USR2 $MAINPID
KillMode=mixed
Restart=always
RestartSec=5
RuntimeDirectory=tunhub-front
RuntimeDirectoryMode=0700
LimitNOFILE=262144

[Install]
WantedBy=multi-user.target
'''
STUB_TEXT = (b'HTTP/1.0 404 Not Found\r\nCache-Control: no-cache\r\nConnection: close\r\n'
             b'Content-Type: text/plain\r\nContent-Length: 10\r\n\r\nNot Found\n')


class FrontError(Exception):
    def __init__(self, code='front_failed'):
        self.code = code


def run(argv, timeout=30, check=True):
    """No shell, bounded, output never forwarded (it may quote the config)."""
    return sysutil_run(argv, timeout=timeout, check=check, error=FrontError('front_failed'), max_output=1048576)


# ------------------------------------------------------------------ state


@contextlib.contextmanager
def lock(wait=LOCK_WAIT):
    """The front's own lock: the job steps and the runtime helpers."""
    try:
        fd = open_lock(LOCK)
    except OSError:
        raise FrontError('front_failed') from None
    try:
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > deadline:
                    raise FrontError('front_busy') from None
                time.sleep(0.2)
        yield
    finally:
        os.close(fd)


def load():
    if not STATE.exists():
        return None
    safe_file(STATE)
    return json.loads(STATE.read_text())


def save(state):
    if state is None:
        STATE.unlink(missing_ok=True)
    else:
        atomic_file(STATE, canonical(state).encode())


def observed(state):
    """The hash the app echoes: everything but the short-lived runtime routes
    and the digest of the written files."""
    return digest(None if state is None else {k: v for k, v in state.items() if k not in ('runtime', 'written')})


def written(config, stub, unit):
    """Digest of the files a hand edit is looked for in. The slot backends at
    the end of the config follow the runtime routes and are left out."""
    return digest(dict(config=config.split(SLOT_MARKER)[0], stub=stub, unit=unit))


# ------------------------------------------------------------------ payload


def _hex(value, size=32):
    return isinstance(value, str) and re.fullmatch('[a-f0-9]{%d}' % size, value) is not None


def _address(value, wildcard=False):
    if not isinstance(value, str) or len(value) > 45:
        raise FrontError('invalid')
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError:
        raise FrontError('invalid') from None
    if parsed.is_unspecified:
        if not wildcard:
            raise FrontError('invalid')
    elif parsed.is_loopback or parsed.is_link_local or parsed.is_multicast:
        raise FrontError('invalid')
    return str(parsed)


def _route(value):
    if type(value) is not dict or set(value) != {'id', 'kind', 'serverNames', 'port'}:
        raise FrontError('invalid')
    if not _hex(value['id']) or value['kind'] not in KINDS:
        raise FrontError('invalid')
    if type(value['port']) is not int or not 1024 <= value['port'] <= 65535:
        raise FrontError('invalid')
    names = value['serverNames']
    if type(names) is not list or len(names) > MAX_NAMES or not all(isinstance(n, str) for n in names):
        raise FrontError('invalid')
    lowered = []
    for name in names:
        name = name.lower()
        if name == '':
            continue  # A REALITY "no SNI" entry: only the default route serves it.
        if not NAME.fullmatch(name):
            raise FrontError('invalid')
        if name not in lowered:
            lowered.append(name)
    return dict(id=value['id'], kind=value['kind'], serverNames=lowered, port=value['port'])


def decode(raw):
    """The app's request. enabled=false removes the whole front."""
    try:
        p = json.loads(raw)
    except ValueError:
        raise FrontError('invalid') from None
    if type(p) is not dict or type(p.get('enabled')) is not bool or not _hex(p.get('observedHash'), 64):
        raise FrontError('invalid')
    if not p['enabled']:
        if set(p) != {'enabled', 'observedHash'}:
            raise FrontError('invalid')
        return p
    if set(p) != {'enabled', 'observedHash', 'http', 'acmePort', 'groups'}:
        raise FrontError('invalid')
    if type(p['http']) is not bool or type(p['acmePort']) is not int:
        raise FrontError('invalid')
    if p['acmePort'] and (not 1024 <= p['acmePort'] <= 65535 or not p['http']):
        raise FrontError('invalid')
    if p['acmePort'] < 0 or type(p['groups']) is not list or len(p['groups']) > MAX_ADDRESSES:
        raise FrontError('invalid')
    groups, seen = [], set()
    for group in p['groups']:
        if type(group) is not dict or set(group) != {'address', 'default', 'routes'}:
            raise FrontError('invalid')
        address = _address(group['address'], wildcard=True)
        routes = group['routes']
        if address in seen or type(routes) is not list or len(routes) > MAX_ROUTES:
            raise FrontError('invalid')
        seen.add(address)
        if group['default'] is not None and (not _hex(group['default']) or address in ('0.0.0.0', '::')):
            raise FrontError('invalid')
        routes = [_route(r) for r in routes]
        if len({r['id'] for r in routes}) != len(routes):
            raise FrontError('invalid')
        groups.append(dict(address=address, default=group['default'], routes=routes))
    # One resource is one backend: its id and port agree in every group.
    by_id, by_port = {}, {}
    for route in (r for g in groups for r in g['routes']):
        if by_id.setdefault(route['id'], (route['kind'], route['port'])) != (route['kind'], route['port']):
            raise FrontError('invalid')
        if by_port.setdefault(route['port'], route['id']) != route['id']:
            raise FrontError('invalid')
    if p['acmePort'] and p['acmePort'] in by_port:
        raise FrontError('invalid')
    return dict(enabled=True, observedHash=p['observedHash'], http=p['http'], acmePort=p['acmePort'],
                groups=sorted(groups, key=lambda g: _sort_key(g['address'])))


# ------------------------------------------------------------------ addresses and listeners


def _sort_key(address):
    parsed = ipaddress.ip_address(address)
    return (parsed.version, int(parsed))


def family(address):
    return ipaddress.ip_address(address).version


def group_name(address):
    parsed = ipaddress.ip_address(address)
    if parsed.version == 4:
        return 'g4_' + str(parsed).replace('.', '_')
    return 'g6_' + parsed.exploded.replace(':', '')


def map_path(address, root=None):
    return (ROOT if root is None else root) / 'maps' / (group_name(address) + '.map')


def addresses():
    """Public addresses of this server: global scope, no tunnels, bridges of
    containers or temporary IPv6 privacy addresses."""
    rows = json.loads(run(['/usr/sbin/ip', '-j', '-d', 'address', 'show'], timeout=10).stdout or b'[]')
    found = set()
    for row in rows if isinstance(rows, list) else []:
        name = str(row.get('ifname') or '')
        kind = (row.get('linkinfo') or {}).get('info_kind') if isinstance(row.get('linkinfo'), dict) else None
        if name.startswith(SKIP_PREFIXES) or kind in SKIP_KINDS:
            continue
        for entry in row.get('addr_info') or []:
            if not isinstance(entry, dict) or entry.get('scope') != 'global':
                continue
            if any(entry.get(flag) for flag in ('tentative', 'dadfailed', 'deprecated', 'temporary')):
                continue
            try:
                parsed = ipaddress.ip_address(entry.get('local'))
            except ValueError:
                continue
            if parsed.is_loopback or parsed.is_link_local or parsed.is_multicast or parsed.is_unspecified:
                continue
            found.add(str(parsed))
    return sorted(found, key=_sort_key)[:MAX_ADDRESSES]


def listeners():
    from runner_inspect import web_listeners
    result = []
    for entry in web_listeners((HTTP_PORT, TLS_PORT)):
        try:
            result.append(dict(entry, address=str(ipaddress.ip_address(entry['address']))))
        except ValueError:
            continue
    return result


def _released(address, releasing):
    """A listener our own transaction removes (an Xray inbound that moves
    behind the front, is deleted or changes its port)."""
    wild = ('0.0.0.0', '::')
    return address in releasing or address in wild and any(a in wild for a in releasing)


def port_status(address, port, held, releasing=()):
    """'front' when the front listens there, 'free' when it can bind now or
    only a listener in ``releasing`` holds it, else 'busy' with the holder
    ('haproxy', 'nginx', 'other')."""
    wild = ('0.0.0.0', '::') if family(address) == 4 else ('::',)
    mine = [e for e in held if e['port'] == port and (e['address'] == address or e['address'] in wild)]
    freed = [e for e in mine if e['program'] != 'front' and _released(e['address'], releasing)]
    mine = [e for e in mine if e not in freed]
    exact = [e['program'] for e in mine if e['address'] == address]
    if exact and all(p == 'front' for p in exact):
        return 'front', None
    if not exact and port_available(address, port):
        return 'free', None
    holders = [p for p in exact if p != 'front'] + [e['program'] for e in mine
                                                    if e['address'] != address and e['program'] != 'front']
    if freed and not holders:
        return 'free', None
    return 'busy', (holders[0] if holders else 'other')


# ------------------------------------------------------------------ desired state


def effective(groups, address):
    """Routes of ``address``: its own, then those of a wildcard group that
    covers it (0.0.0.0 covers IPv4, :: covers both)."""
    covering = [address] + (['0.0.0.0', '::'] if family(address) == 4 else ['::'])
    own = next((g for g in groups if g['address'] == address), None)
    routes, ids = [], set()
    for key in covering:
        group = next((g for g in groups if g['address'] == key), None)
        for route in (group or {}).get('routes', []):
            if route['id'] not in ids:
                ids.add(route['id'])
                routes.append(route)
    return routes, (own or {}).get('default')


def check_names(routes):
    """SNI is unique inside a group, without regard to case, over every name
    of every route (the whole REALITY serverNames list)."""
    seen = {}
    for route in routes:
        for name in route['serverNames']:
            if seen.setdefault(name, route['id']) != route['id']:
                raise FrontError('front_sni_conflict')


def default_route(routes, chosen):
    if chosen is not None:
        route = next((r for r in routes if r['id'] == chosen), None)
        if route is None or route['kind'] not in DEFAULT_KINDS:
            raise FrontError('invalid')
        return route
    for kind in DEFAULT_KINDS:
        route = next((r for r in routes if r['kind'] == kind), None)
        if route is not None:
            return route
    return None


def desired(p, found, held, releasing=()):
    """The groups the front will serve. Every public address gets a group;
    one without routes is variant (a). An address held by a foreign
    listener is left to it and marked busy; ``releasing`` names addresses
    whose 443 listener our own transaction removes before the front binds."""
    concrete = {g['address'] for g in p['groups'] if g['address'] not in ('0.0.0.0', '::')}
    missing = concrete - set(found)
    if missing:
        raise FrontError('front_address_missing')
    result = []
    for address in sorted(found, key=_sort_key):
        routes, chosen = effective(p['groups'], address)
        tls, program = port_status(address, TLS_PORT, held, releasing)
        if tls == 'busy':
            if address in concrete and routes:
                raise FrontError('front_port_busy')
            # Wildcard routes reach only the addresses the front holds.
            result.append(dict(address=address, tls='busy', program=program, http='off', default=None,
                               defaultKind='close', routes=[]))
            continue
        check_names(routes)
        default = default_route(routes, chosen)
        http, http_program = port_status(address, HTTP_PORT, held) if p['http'] else ('off', None)
        entry = dict(address=address, tls='front', program=None, http='busy' if http == 'busy' else
                     'front' if http in ('front', 'free') else 'off', default=default['id'] if default else None,
                     defaultKind=default['kind'] if default else 'close', routes=routes)
        if http == 'busy':
            entry['httpProgram'] = http_program
        result.append(entry)
    if not any(g['tls'] == 'front' for g in result):
        raise FrontError('front_port_busy')
    return result


def state_for(p, groups):
    return dict(version=1, http=p['http'], acmePort=p['acmePort'], groups=p['groups'],
                bound=dict(tls=[g['address'] for g in groups if g['tls'] == 'front'],
                           http=[g['address'] for g in groups if g['http'] == 'front']),
                busy=[dict(address=g['address'], port=port, program=g[key])
                      for g in groups for port, key, flag in ((TLS_PORT, 'program', 'tls'), (HTTP_PORT, 'httpProgram', 'http'))
                      if g[flag] == 'busy'],
                runtime=[])


def served(state):
    """The groups a state describes, recomputed without reading the system."""
    result = []
    for address in state['bound']['tls']:
        routes, chosen = effective(state['groups'], address)
        default = default_route(routes, chosen)
        result.append(dict(address=address, routes=routes, default=default['id'] if default else None,
                           defaultKind=default['kind'] if default else 'close'))
    return result


def backends(state):
    """{resource id: (group address, route)} of every resource behind the front."""
    result = {}
    for group in (state or {}).get('groups', []):
        for route in group['routes']:
            result.setdefault(route['id'], (group['address'], route))
    return result


def removal(state, found, held):
    """What removing the front with its resources does. Each resource goes
    back to its own address:443 (``returns``: id, kind, address). Possible
    only when every group the front serves has at most one resource
    (``crowded``: those with more; a wildcard one counts in every group of
    its family, so it returns to the wildcard only alone), every concrete
    address is still on the server (``missing``) and no foreign service
    holds 443 where a wildcard resource binds again (``busy``)."""
    if state is None:
        return dict(returns=[], crowded=[], missing=[], busy=[])
    routed = backends(state)
    returns = [dict(id=rid, kind=route['kind'], address=address) for rid, (address, route) in sorted(routed.items())]
    crowded = [a for a in state['bound']['tls'] if len(effective(state['groups'], a)[0]) > 1]
    wild = {r['address'] for r in returns if r['address'] in ('0.0.0.0', '::')}
    missing = sorted({r['address'] for r in returns if r['address'] not in wild and r['address'] not in found},
                     key=_sort_key)
    busy = [a for a in sorted(found, key=_sort_key) if a not in state['bound']['tls']
            and ('::' in wild or '0.0.0.0' in wild and family(a) == 4)
            and port_status(a, TLS_PORT, held)[0] == 'busy']
    return dict(returns=returns, crowded=crowded, missing=missing, busy=busy)


def allocate(rid, taken):
    """A free internal port for resource ``rid``: the same on every call for
    the same system (the plan's fingerprint covers it), none of ``taken``."""
    low, high = FRONT_PORTS
    start = int(hashlib.sha256(rid.encode()).hexdigest()[:8], 16) % (high - low)
    for step in range(512):
        port = low + (start + step) % (high - low)
        if port not in taken and port_available('127.0.0.1', port):
            return port
    raise FrontError('front_port_busy')


def endpoint(port, state=None):
    """Where a client reaches the backend 127.0.0.1:``port`` through the
    front: (public address, 443), None when it is no backend or the front
    holds no address of its group."""
    try:
        state = load() if state is None else state
    except (OSError, ValueError, FrontError, PanelError):
        return None
    for address, route in backends(state).values():
        if route['port'] != port:
            continue
        bound = state['bound']['tls']
        if address not in ('0.0.0.0', '::'):
            return (address, TLS_PORT) if address in bound else None
        usable = [a for a in bound if address == '::' or family(a) == 4]
        return (usable[0], TLS_PORT) if usable else None
    return None


# ------------------------------------------------------------------ configuration


def backend(route):
    return 'tunhub_b%d' % route['port']


def map_entries(group, runtime):
    entries = {}
    for route in group['routes']:
        for name in route['serverNames']:
            entries[name] = backend(route)
    for entry in runtime:
        if entry['address'] == group['address'] and not entry.get('src'):
            entries[entry['sni']] = 'tunhub_p%d' % entry['slot']
    return entries


def acl_path(address, slot, kind, root=None):
    """The pattern file of a slot's source-limited rule: kind sni or src."""
    return (ROOT if root is None else root) / 'maps' / ('%s.p%d-%s.acl' % (group_name(address), slot, kind))


def acl_entries(address, runtime):
    """{acl path: the patterns it holds} of every slot of ``address``."""
    entries = {acl_path(address, slot, kind): set() for slot in range(SLOTS) for kind in ('sni', 'src')}
    for entry in runtime:
        if entry['address'] == address and entry.get('src'):
            entries[acl_path(address, entry['slot'], 'sni')].add(entry['sni'])
            entries[acl_path(address, entry['slot'], 'src')].add(entry['src'])
    return entries


def default_backend(group):
    if group['default'] is None:
        return CLOSE
    return backend(next(r for r in group['routes'] if r['id'] == group['default']))


def bind(address, port):
    return ('[%s]:%d' % (address, port)) if family(address) == 6 else ('%s:%d' % (address, port))


def render(state, root=None):
    """Every file of the front for ``state``, keyed by its path under root.
    Paths inside the config point under ``root`` (a staging copy is checked
    with ``haproxy -c`` before the real files change)."""
    root = ROOT if root is None else root
    groups = served(state)
    runtime = state.get('runtime', [])
    lines = ['# Generated by the TunHub runner; changes are overwritten.',
             'global',
             '    maxconn 65535',
             '    user haproxy',
             '    group haproxy',
             '    stats socket %s mode 600 level admin' % SOCKET,
             '    stats timeout 30s',
             '    hard-stop-after 30m',
             '',
             'defaults',
             '    mode tcp',
             '    timeout connect 5s',
             '    timeout client 1h',
             '    timeout server 1h',
             '    timeout client-fin 30s',
             '    timeout server-fin 30s',
             '']
    files = {}
    for group in groups:
        name = group_name(group['address'])
        path = map_path(group['address'], root)
        entries = map_entries(group, runtime)
        files[path] = ''.join('%s %s\n' % (k, entries[k]) for k in sorted(entries)).encode()
        fallback = default_backend(group)
        lines += ['frontend tls_' + name,
                  '    bind ' + bind(group['address'], TLS_PORT),
                  '    tcp-request inspect-delay 5s',
                  '    tcp-request content accept if { req.ssl_hello_type 1 }']
        live = acl_entries(group['address'], runtime)
        for slot in range(SLOTS):
            sni, src = (acl_path(group['address'], slot, kind, root) for kind in ('sni', 'src'))
            for kind, acl in (('sni', sni), ('src', src)):
                patterns = live[acl_path(group['address'], slot, kind)]
                files[acl] = ''.join('%s\n' % p for p in sorted(patterns)).encode()
            lines.append('    use_backend tunhub_p%d if { req.ssl_sni,lower -m str -f %s } { src -f %s }' % (slot, sni, src))
        lines += ['    use_backend %%[req.ssl_sni,lower,map(%s,%s)]' % (path, fallback),
                  '    default_backend ' + fallback,
                  '']
    stub = root / 'stub.http'
    files[stub] = STUB_TEXT
    if state['bound']['http']:
        lines += ['frontend http',
                  '    mode http']
        lines += ['    bind ' + bind(a, HTTP_PORT) for a in state['bound']['http']]
        lines += ['    timeout client 10s',
                  '    timeout http-request 5s']
        if state['acmePort']:
            lines.append('    use_backend %s if { path_beg /.well-known/acme-challenge/ }' % ACME_BACKEND)
        lines += ['    default_backend ' + STUB_BACKEND, '']
        if state['acmePort']:
            lines += ['backend ' + ACME_BACKEND, '    mode http', '    timeout server 10s',
                      '    errorfile 503 %s' % stub, '    server s 127.0.0.1:%d' % state['acmePort'], '']
        lines += ['backend ' + STUB_BACKEND, '    mode http', '    errorfile 503 %s' % stub, '']
    lines += ['backend ' + CLOSE, '']
    ports = sorted({r['port'] for g in groups for r in g['routes']})
    for port in ports:
        lines += ['backend tunhub_b%d' % port, '    server s 127.0.0.1:%d' % port, '']
    slots = {e['slot']: e['port'] for e in runtime}
    for slot in range(SLOTS):
        port = slots.get(slot)
        lines += ['backend tunhub_p%d' % slot,
                  '    server s 127.0.0.1:%d%s' % (port or 1, '' if port else ' disabled'), '']
    files[root / 'haproxy.cfg'] = '\n'.join(lines).encode()
    return files


# ------------------------------------------------------------------ system


def version():
    """(major, minor) of the installed HAProxy, None when it is absent."""
    if not HAPROXY.exists():
        return None
    output = run([str(HAPROXY), '-v'], timeout=10, check=False).stdout.decode('utf-8', 'replace')
    match = re.search(r'HA-?Proxy version ([0-9]+)\.([0-9]+)', output)
    return (int(match.group(1)), int(match.group(2))) if match else None


def candidate():
    policy = run(['/usr/bin/apt-cache', 'policy', 'haproxy'], timeout=60).stdout.decode('utf-8', 'replace')
    match = re.search(r'Candidate: ([^\s]+)', policy)
    if not match or match.group(1) == '(none)' or not re.fullmatch('[A-Za-z0-9.+:~_-]+', match.group(1)):
        raise FrontError('front_package_failed')
    return match.group(1)


def install(job_id):
    """The exact apt candidate, as certbot is installed for TrustTunnel. The
    package's own haproxy.service is left as the package sets it up."""
    if HAPROXY.exists():
        return False
    from apt import AptError, run as apt_run
    unit = 'tunhub-front-haproxy-' + job_id[:16]
    try:
        apt_run(['-o', 'APT::Update::Error-Mode=any', 'update'], unit=unit + '-update')
        apt_run(['--assume-yes', '--no-install-recommends', 'install', 'haproxy=' + candidate()], unit=unit)
    except AptError:
        raise FrontError('front_package_failed') from None
    if not HAPROXY.exists():
        raise FrontError('front_package_failed')
    return True


def check_config(path):
    if run([str(HAPROXY), '-c', '-q', '-f', str(path)], timeout=30, check=False).returncode != 0:
        raise FrontError('front_config_failed')


def systemctl(*args, check=True):
    result = run([SYSTEMCTL] + list(args), timeout=90, check=False)
    if check and result.returncode != 0:
        raise FrontError('front_service_failed')
    return result.returncode == 0


def unit_active():
    return systemctl('is-active', '--quiet', UNIT_NAME, check=False)


def unit_enabled():
    return systemctl('is-enabled', '--quiet', UNIT_NAME, check=False)


def admin(command, timeout=5):
    """One runtime API command; the reply text. Commands are built here from
    validated names only (no ';' or newline reaches the socket)."""
    if any(c in command for c in ';\n\r'):
        raise FrontError('invalid')
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(timeout)
    try:
        client.connect(str(SOCKET))
        client.sendall(command.encode() + b'\n')
        data = b''
        while len(data) < 4 * 1048576:
            chunk = client.recv(65536)
            if not chunk:
                break
            data += chunk
        return data.decode('utf-8', 'replace')
    except OSError:
        raise FrontError('front_service_failed') from None
    finally:
        client.close()


def actual_acl(path):
    """The live patterns of one ACL file as the running HAProxy holds them."""
    patterns = set()
    for line in admin('show acl %s' % path).splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0].startswith('0x'):
            patterns.add(fields[1])
    return patterns


def actual_map(address):
    """The live SNI map of ``address`` as the running HAProxy holds it."""
    entries = {}
    for line in admin('show map %s' % map_path(address)).splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[0].startswith('0x'):
            entries[fields[1]] = fields[2]
    return entries


def _write(path, data, mode=0o644):
    atomic_file(path, data, mode)


def _directory(path, mode=0o755):
    path.mkdir(mode=mode, parents=True, exist_ok=True)
    meta = path.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
        raise FrontError('front_conflict')


def _read(path):
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_size > 4 * 1048576:
        raise FrontError('front_conflict')
    return path.read_bytes().decode('utf-8')  # Not read_text: stub.http keeps its CRLF.


def pattern_files():
    """The maps and ACL pattern files the front owns."""
    return list(MAPS.glob('*.map')) + list(MAPS.glob('*.acl'))


def snapshot():
    """The front's files and service as they are now, for a rollback."""
    maps = {}
    if MAPS.is_dir():
        for path in sorted(pattern_files()):
            maps[path.name] = _read(path)
    state = _read(STATE)
    return dict(config=_read(CONFIG), stub=_read(STUB), unit=_read(UNIT), maps=maps,
                state=json.loads(state) if state is not None else None,
                active=unit_active(), enabled=unit_enabled())


def write_files(files, unit=UNIT_TEXT):
    """Maps first, the config last: a restart in between never reads a
    config naming a map that is not there yet. Returns whether the unit
    file changed."""
    _directory(ROOT)
    _directory(MAPS)
    wanted = set()
    config = None
    for path, data in sorted(files.items()):
        if path.name == 'haproxy.cfg':
            config = (path, data)
            continue
        if path.parent == MAPS:
            wanted.add(path.name)
        _write(path, data)
    for path in pattern_files():
        if path.name not in wanted:
            path.unlink()
    if config is not None:
        _write(*config)
    changed = _read(UNIT) != unit
    if changed:
        _write(UNIT, unit.encode())
        systemctl('daemon-reload')
    return changed


def remove_files():
    if UNIT.exists():
        systemctl('disable', '--now', UNIT_NAME, check=False)
        UNIT.unlink()
        systemctl('daemon-reload')
    systemctl('reset-failed', UNIT_NAME, check=False)
    if ROOT.exists():
        shutil.rmtree(str(ROOT))
    save(None)


def validate(state, job_id):
    """``haproxy -c`` on a staging copy, before the real files change."""
    staging = ROOT / ('.staging-' + job_id)
    _directory(ROOT)
    if staging.exists():
        shutil.rmtree(str(staging))
    staging.mkdir(mode=0o700)
    try:
        (staging / 'maps').mkdir(mode=0o700)
        for path, data in render(state, staging).items():
            _write(path, data, 0o600)
        check_config(staging / 'haproxy.cfg')
    finally:
        shutil.rmtree(str(staging), ignore_errors=True)


def start_or_reload(unit_changed, enable=True):
    systemctl('enable' if enable else 'disable', UNIT_NAME)
    if unit_active() and not unit_changed:
        systemctl('reload', UNIT_NAME)
    else:
        # A changed unit or a stopped/failed front: a reload would keep the old
        # process or nothing at all.
        systemctl('restart', UNIT_NAME)


def observe(state):
    """What runs, read from the system: problems as a list of short codes,
    empty when the front serves exactly ``state``."""
    problems = []
    if not unit_active():
        return ['inactive']
    held = listeners()
    for port, key in ((TLS_PORT, 'tls'), (HTTP_PORT, 'http')):
        for address in state['bound'][key]:
            if port_status(address, port, held)[0] != 'front':
                problems.append('listener')
    for group in served(state):
        try:
            if actual_map(group['address']) != map_entries(group, state.get('runtime', [])):
                problems.append('map')
            elif any(actual_acl(path) != patterns
                     for path, patterns in acl_entries(group['address'], state.get('runtime', [])).items()):
                problems.append('map')
        except FrontError:
            problems.append('api')
    return problems


def install_state(new, job_id, unit_changed=None):
    """Write the files of ``new`` after haproxy -c on a staging copy, keeping
    the live runtime routes of addresses it still serves. ``unit_changed`` is
    called at once when the unit file changed (a restart, not a reload)."""
    state = dict(new)
    old = load()
    state['runtime'] = [e for e in (old or {}).get('runtime', [])
                        if e['address'] in state['bound']['tls'] and e['expires'] > time.time()]
    validate(state, job_id)
    files = render(state)
    if write_files(files) and unit_changed is not None:
        unit_changed()
    check_config(CONFIG)
    # What was written, not what a later runner would render: an update that
    # renders differently is no hand edit.
    state['written'] = written(files[CONFIG].decode(), STUB_TEXT.decode(), UNIT_TEXT)
    save(state)


def confirm():
    """The front serves exactly its saved state, read from the system."""
    state = load()
    if state is None or not settle(lambda: not observe(state)):
        raise FrontError('front_service_failed')


def settle(check, timeout=None):
    deadline = time.monotonic() + (SETTLE if timeout is None else timeout)
    while True:
        if check():
            return True
        if time.monotonic() > deadline:
            return False
        time.sleep(0.5)


def absent():
    held = [e for e in listeners() if e['program'] == 'front']
    return not unit_active() and not UNIT.exists() and not ROOT.exists() and not held


# ------------------------------------------------------------------ RPC


def plan_value(store, p, job_id=None):
    """Read-only: what an apply of ``p`` would do and its fingerprint."""
    old = load()
    if p['observedHash'] != observed(old):
        raise FrontError('front_conflict')
    current = version()
    if current is not None and current < MINIMUM:
        raise FrontError('front_unsupported')
    if not p['enabled']:
        if old is None:
            raise FrontError('front_missing')
        # Its resources go back to their own address:443 in the same job.
        leave = removal(old, addresses(), listeners())
        if leave['crowded']:
            raise FrontError('front_in_use')
        if leave['missing']:
            raise FrontError('front_address_missing')
        if leave['busy']:
            raise FrontError('front_port_busy')
        value = dict(enabled=False, old=old, groups=[], install=False, returns=leave['returns'])
    else:
        found = addresses()
        groups = desired(p, found, listeners())
        acme = p['acmePort']
        if p['http'] and not acme:
            taken = {r['port'] for g in p['groups'] for r in g['routes']} | {
                e['port'] for e in (old or {}).get('runtime', [])}
            acme = (old['acmePort'] if old and old.get('acmePort') and old['acmePort'] not in taken
                    else allocate('acme', taken))
        value = dict(enabled=True, old=old, groups=groups, install=current is None,
                     http=p['http'], acmePort=acme, new=state_for(dict(p, acmePort=acme), groups))
    value['fingerprint'] = digest(dict(payload=p, old=old, groups=value['groups'], install=value['install'],
                                       acmePort=value.get('acmePort'), returns=value.get('returns')))
    return value


def plan(store, req):
    value = plan_value(store, decode(req['payload']))
    return dict(fingerprint=value['fingerprint'], install=value['install'], groups=value['groups'],
                returns=value.get('returns', []))


def public(store=None):
    """front_state: the requested state, what the system shows and whether
    they agree. Works before the front exists (conflicts on 443 and 80)."""
    state = load()
    held = listeners()
    found = addresses()
    current = version()
    active = unit_active() if UNIT.exists() else False
    groups = []
    by_address = {g['address']: g for g in served(state)} if state else {}
    for address in sorted(set(found) | set(by_address), key=_sort_key):
        tls, program = port_status(address, TLS_PORT, held) if address in found else ('missing', None)
        http, http_program = port_status(address, HTTP_PORT, held) if address in found else ('missing', None)
        group = by_address.get(address)
        entry = dict(address=address, family=family(address), tls=tls, tlsProgram=program, http=http,
                     httpProgram=http_program, default=group['default'] if group else None,
                     defaultKind=group['defaultKind'] if group else None,
                     routes=group['routes'] if group else [], actual=None)
        if group and active and tls == 'front':
            try:
                entry['actual'] = sorted([k, v] for k, v in actual_map(address).items())
            except FrontError:
                pass
        groups.append(entry)
    issues = problems(state, active, current) if state else []
    # Whether something listens on each backend port (a disabled inbound or
    # one moved by hand in 3x-ui does not).
    listening = [dict(id=rid, address=address, port=route['port'], kind=route['kind'],
                      listening=not port_available('127.0.0.1', route['port']))
                 for rid, (address, route) in sorted(backends(state).items())]
    return dict(installed=current is not None, version='%d.%d' % current if current else None,
                enabled=state is not None, active=active, observedHash=observed(state),
                http=state['http'] if state else False, acmePort=state['acmePort'] if state else 0,
                groups=groups, backends=listening, runtime=list(state.get('runtime', [])) if state else [],
                drift=bool(issues), issues=issues, foreign=[e for e in held if e['program'] != 'front'],
                # Public addresses that appeared after the last apply: the
                # front takes them (variant (a)) at its next apply.
                pending=[a for a in sorted(found, key=_sort_key) if state and a not in state['bound']['tls']
                         and port_status(a, TLS_PORT, held)[0] != 'busy'],
                removal=removal(state, found, held))


def edited(state):
    """The front's files differ from what the runner last wrote for ``state``
    (a hand edit), by the digest saved with it."""
    config, stub, unit = _read(CONFIG), _read(STUB), _read(UNIT)
    if config is None or stub is None or unit is None:
        return True
    return written(config, stub, unit) != state.get('written')


def problems(state, active, current):
    """Why the front differs from ``state``, read from the system, as short
    codes the app shows: package (haproxy removed), inactive (the service
    stopped), listener, map, api (observe), config (files edited by hand).
    Nothing is corrected: the next apply writes everything again."""
    result = [] if current is not None else ['package']
    result += ['inactive'] if not active else sorted(set(observe(state)))
    try:
        if edited(state):
            result.append('config')
    except FrontError:
        result.append('config')
    return result


# ------------------------------------------------------------------ runtime routes


def runtime_add(address, sni, port, ttl=RUNTIME_TTL, now=None, src=None):
    """A temporary route without a reload: ``sni`` on ``address`` goes to
    127.0.0.1:``port`` through a free slot backend. It survives a reload
    (the config is rendered with live runtime routes) and ends with
    runtime_remove or at sweep after ``ttl``. Returns the slot.

    Without ``src`` the route is a map entry and ``sni`` must be free in the
    group. With ``src`` (one address) only connections from it take the
    route, through the slot's ACL rule ahead of the map: ``sni`` may be a
    route's own name, whose other clients keep reaching the resource.

    Repeating the call for the same route (a crash after it, before the
    caller recorded it) returns its slot once the live state shows it."""
    address = _address(address)
    sni = sni.lower() if isinstance(sni, str) else ''
    if not NAME.fullmatch(sni) or type(port) is not int or not 1024 <= port <= 65535:
        raise FrontError('invalid')
    if src is not None:
        src = _address(src)
    with lock():
        state = load()
        if state is None or address not in state['bound']['tls'] or not unit_active():
            raise FrontError('front_missing')
        group = next(g for g in served(state) if g['address'] == address)
        same = next((e for e in state['runtime'] if (e['address'], e['sni']) == (address, sni)), None)
        if same is not None and same['port'] == port and same.get('src') == src:
            if _live(same):
                return same['slot']
            _drop(same)
            state['runtime'].remove(same)
            save(state)
        elif same is not None or src is None and sni in map_entries(group, state['runtime']):
            raise FrontError('front_sni_conflict')
        used = {e['slot'] for e in state['runtime']}
        slot = next((s for s in range(SLOTS) if s not in used), None)
        if slot is None:
            raise FrontError('front_busy')
        entry = dict(address=address, sni=sni, slot=slot, port=port,
                     expires=int((now if now is not None else time.time()) + ttl))
        if src is not None:
            entry['src'] = src
        # Recorded first: a crash after the live change still has it swept.
        state['runtime'].append(entry)
        save(state)
        name = 'tunhub_p%d/s' % slot
        try:
            admin('set server %s addr 127.0.0.1 port %d' % (name, port))
            admin('enable server %s' % name)
            if src is None:
                admin('add map %s %s tunhub_p%d' % (map_path(address), sni, slot))
            else:
                # The source first: the rule matches only with both.
                for kind, value in (('src', src), ('sni', sni)):
                    path = acl_path(address, slot, kind)
                    admin('clear acl %s' % path)
                    admin('add acl %s %s' % (path, value))
            if not _live(entry):
                raise FrontError('front_service_failed')
        except FrontError:
            try:
                _drop(entry)
                state['runtime'].remove(entry)
                save(state)
            except FrontError:
                pass  # Recorded: sweep removes it at expiry.
            raise
        return slot


def _live(entry):
    """The running HAProxy routes ``entry`` (its map entry or both ACLs)."""
    slot = entry['slot']
    if not entry.get('src'):
        return actual_map(entry['address']).get(entry['sni']) == 'tunhub_p%d' % slot
    return (actual_acl(acl_path(entry['address'], slot, 'src')) == {entry['src']}
            and actual_acl(acl_path(entry['address'], slot, 'sni')) == {entry['sni']})


def _drop(entry):
    try:
        if entry.get('src'):
            # The SNI first: a rule left with a source alone matches nothing.
            for kind in ('sni', 'src'):
                admin('clear acl %s' % acl_path(entry['address'], entry['slot'], kind))
        else:
            admin('del map %s %s' % (map_path(entry['address']), entry['sni']))
        admin('disable server tunhub_p%d/s' % entry['slot'])
    except FrontError:
        if unit_active():
            raise


def runtime_remove(address, sni, port=None):
    """Drop the route of ``sni`` on ``address`` (only the one to ``port``
    when given); False when there is none."""
    address = _address(address)
    with lock():
        state = load()
        if state is None:
            return False
        entry = next((e for e in state['runtime'] if (e['address'], e['sni']) == (address, sni.lower())
                      and port in (None, e['port'])), None)
        if entry is None:
            return False
        _drop(entry)
        state['runtime'].remove(entry)
        save(state)
        return True


def sweep(now=None):
    """Remove expired runtime routes; the number removed."""
    now = time.time() if now is None else now
    with lock():
        state = load()
        if state is None:
            return 0
        expired = [e for e in state['runtime'] if e['expires'] <= now]
        for entry in expired:
            _drop(entry)
            state['runtime'].remove(entry)
        if expired:
            save(state)
        return len(expired)


# ------------------------------------------------------------------ job


class FrontApply:
    """front_apply: 0 plan and snapshot, 1 package, 2 files (checked with
    haproxy -c first), 3 start/reload or removal, 4 read back. Each step is
    idempotent; a failure or a cancel restores the snapshot and confirms it
    by reading the system. The haproxy package stays installed."""

    def __init__(self, store, req):
        self.store, self.req = store, req
        self.path = store.directory / ('front-' + req['id'] + '.json')

    def read(self):
        safe_file(self.path, 16 * 1048576)
        value = json.loads(self.path.read_text())
        if value['requestHash'] != digest(self.req['payload']):
            raise FrontError('front_conflict')
        return value

    def mark(self, value, flag):
        value[flag] = True
        atomic_file(self.path, canonical(value).encode())

    def prepare(self):
        value = plan_value(self.store, decode(self.req['payload']))
        if value['fingerprint'] != self.req['fingerprint']:
            raise FrontError('front_conflict')
        value['snapshot'] = snapshot()
        value['requestHash'] = digest(self.req['payload'])
        if value.get('returns'):
            # The removal moves its resources back: what undo puts back,
            # read before any effect.
            import front_join
            value['items'] = front_join.returning(self.store, value['returns'])
            value['moved'] = front_join.capture(self.store, value['items'])
        atomic_file(self.path, canonical(value).encode())

    def step(self, checkpoint):
        with lock():
            if checkpoint == 0 and not self.path.exists():
                self.prepare()
            value = self.read()
            if value.get('rollingBack') or value.get('rolledBack'):
                raise FrontError('front_conflict')
            if checkpoint > 0 and not value.get('started'):
                self.mark(value, 'started')
            if checkpoint == 1 and value['enabled']:
                install(self.req['id'])
                current = version()
                if current is None or current < MINIMUM:
                    raise FrontError('front_unsupported')
            elif checkpoint == 2 and value['enabled']:
                self.configure(value)
            elif checkpoint == 3:
                if value['enabled']:
                    start_or_reload(value.get('unitChanged', False))
                else:
                    # Runtime routes left by a probe end with the front (a
                    # live probe refuses the job's submit: probe_busy).
                    remove_files()
            elif checkpoint == 4:
                if value['enabled']:
                    confirm()
                elif not settle(absent):
                    raise FrontError('front_service_failed')
        if not value['enabled'] and checkpoint in (3, 4):
            self.leave(value, checkpoint)
        with self.store.db:
            self.store.checkpoint(self.req['id'], checkpoint + 1, EVENTS[checkpoint], COUNT)

    def leave(self, value, checkpoint):
        """Once the front released their addresses: the resources listen on
        their own address:443 again (QUIC of TrustTunnel stays off, its exit
        stays), certbot renews on its own port 80; confirmed by reading."""
        import tt_certificates
        items = value.get('items')
        if checkpoint == 3:
            if not settle(absent):
                raise FrontError('front_service_failed')
            if not value.get('releasing'):
                self.mark(value, 'releasing')
            if items:
                import front_join
                front_join.release(self.store, items)
        elif items and not settle(lambda: all(not port_available(i['address'], TLS_PORT) for i in items if i['enabled'])):
            raise FrontError('front_service_failed')
        tt_certificates.renewal_routes(None)

    def configure(self, value):
        def unit_changed():
            if not value.get('unitChanged'):
                value['unitChanged'] = True
                atomic_file(self.path, canonical(value).encode())
        install_state(value['new'], self.req['id'], unit_changed)

    def rollback(self):
        if not self.path.exists():
            return
        value = self.read()
        if value.get('rolledBack'):
            return
        if value.get('started'):
            if not value.get('rollingBack'):
                self.mark(value, 'rollingBack')
            if value.get('releasing') and value.get('items'):
                # Resources leave their addresses before the front takes them.
                import front_join
                front_join.unrelease(self.store, value['items'], value['moved'])
            with lock():
                restore(value['snapshot'])
            if value.get('releasing'):
                import tt_certificates
                tt_certificates.renewal_routes(tt_certificates.acme_port(value['snapshot']['state']))
        self.mark(value, 'rolledBack')


def restore(old):
    """Put the snapshot back and confirm it from the system."""
    if old['unit'] is None:
        remove_files()
        if not settle(absent):
            raise FrontError('front_rollback_failed')
        return
    _directory(ROOT)
    _directory(MAPS)
    for name, text in old['maps'].items():
        _write(MAPS / name, text.encode())
    for path in pattern_files():
        if path.name not in old['maps']:
            path.unlink()
    for path, text in ((STUB, old['stub']), (CONFIG, old['config'])):
        if text is None:
            path.unlink(missing_ok=True)
        else:
            _write(path, text.encode())
    unit_changed = _read(UNIT) != old['unit']
    if unit_changed:
        _write(UNIT, old['unit'].encode())
        systemctl('daemon-reload')
    save(old['state'])
    if old['active']:
        start_or_reload(unit_changed, old['enabled'])
        state = old['state']
        if state is not None and not settle(lambda: not observe(state)):
            raise FrontError('front_rollback_failed')
    else:
        systemctl('enable' if old['enabled'] else 'disable', UNIT_NAME, check=False)
        systemctl('stop', UNIT_NAME, check=False)
        if not settle(lambda: not unit_active()):
            raise FrontError('front_rollback_failed')

