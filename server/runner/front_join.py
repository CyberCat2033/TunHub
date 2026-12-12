"""Resources of every protocol behind the shared TLS front (front.py).

A resource keeps its own address and port 443 in its spec: that is what
clients reach (endpoint/externalPort). Behind the front it listens on
127.0.0.1:<internal port> instead: a VLESS panel row, a TrustTunnel
listen_address (TCP only: QUIC is off behind the front). The front state
(front.json) records which resources are behind it: one route per resource
id, in the group of its address (0.0.0.0/:: for a wildcard one), with the
internal port. VLESS and TT share the groups, so a server name is unique on
an address across both protocols.

The protocol modules (vless_front, tt_front) describe their resources as
entries (``entry``); the plan of their job decides the placement here
(``plan``): a resource with a route stays behind the front; with a front on
the server a new resource on 443 goes behind it; without one, resources of
ours colliding on an address:443 need it, and so does every resource of ours
that holds a colliding address, of either protocol (a "move", like the
front's creation only with the device's confirmation). The job is the
transaction: step 0 records the placement and the front's snapshot
(``prepare``), the resource steps write the job's own resources, the last
step moves the other protocol's holders and then applies the front
(``finish``). A failure or a cancel puts the front and the moved holders back
(``undo_front``); the protocol module puts its own resources back.

A new front also holds port 80 for ACME (``acmePort``, tt_certificates).
"""
import copy
import importlib
import ipaddress
import json

import front
from panel import PanelError, atomic_file, safe_file
from vless import VlessError, _wild, canonical, digest

LOOPBACK = '127.0.0.1'
WILDCARDS = ('0.0.0.0', '::')
ADAPTERS = dict(vless='vless_front', tt='tt_front')  # holders/capture/move/unmove of each protocol


class Protocol:
    """How one protocol's job names its records and reports front failures."""

    def __init__(self, name, error, busy, invalid, conflict):
        self.name, self.error, self.busy, self.invalid, self.conflict = name, error, busy, invalid, conflict


class errors:
    """Front failures as the protocol's job errors."""

    def __init__(self, protocol):
        self.protocol = protocol

    def __enter__(self):
        return self

    def __exit__(self, kind, error, trace):
        if isinstance(error, front.FrontError):
            raise self.protocol.error(self.protocol.invalid if error.code == 'invalid' else error.code) from None
        return False


def load(protocol):
    with errors(protocol):
        try:
            return front.load()
        except (OSError, ValueError, PanelError):
            raise protocol.error('front_failed') from None


def placed_now(protocol, state=None):
    """{resource id: internal port} of the resources behind the front now."""
    state = load(protocol) if state is None else state
    return {rid: route['port'] for rid, (_, route) in front.backends(state).items()}


def address_of(value):
    value = _wild(value)
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value


def overlap(a, b):
    if a is None or b is None:
        return False
    if a == b or '::' in (a, b):
        return True
    if '0.0.0.0' in (a, b):
        return ':' not in (b if a == '0.0.0.0' else a)  # The IPv4 wildcard covers IPv4 only.
    return False


def entry(rid, protocol, address, port, enabled=True, deleted=False, listening=None, route=None, quic=False,
          **extra):
    """One resource as the placement sees it. ``address``/``port``: its spec
    (where clients reach it); ``listening``: the address it holds 443 on
    directly now, None when it does not; ``route``: (kind, server names) the
    front routes it by, None when the front cannot carry it; ``quic``: QUIC
    is on in the spec (off behind the front)."""
    return dict(extra, id=rid, protocol=protocol, address=address, port=port, enabled=enabled, deleted=deleted,
                listening=listening, route=route, quic=quic)


def plan(protocol, found, others, taken, ids):
    """What the front does for one job: ``found`` the entries of the job's
    resources, ``ids`` every resource id of its payload, ``others()`` the
    other protocol's direct holders of 443 (read only when something may be
    placed), ``taken`` internal ports the protocol uses. None when the front
    takes no part (no front and no resource that needs one): the plan is
    then the plan of a server without the front, byte for byte."""
    state = load(protocol)
    current = front.backends(state)
    on443 = [e for e in found if not e['deleted'] and e['port'] == front.TLS_PORT]
    # A resource whose form moves it from the 443 it holds to an address
    # that holding does not cover arrives there as a newcomer.
    on443 = [dict(e, listening=None) if e['listening'] is not None and not overlap(e['address'], e['listening'])
             else e for e in on443]
    extra = []
    # The other protocol holds an address:443 a newcomer wants only when that
    # port is taken (without a front) or any newcomer goes behind the front.
    newcomers = [e for e in on443 if e['enabled'] and e['id'] not in current and e['listening'] is None]
    if state is not None and newcomers or any(
            not front.port_available(e['address'], front.TLS_PORT) for e in newcomers if e['address']):
        extra = [e for e in others() if e['id'] not in current and e['listening'] is not None]
    on443 += extra
    place = {e['id'] for e in on443 if e['id'] in current}
    newcomers = [e for e in on443 if e['enabled'] and e['id'] not in current and e['listening'] is None]
    holders = [e for e in on443 if e['enabled'] and e['id'] not in current and e['listening'] is not None]
    for e in newcomers:
        if state is not None or any(o is not e and overlap(e['address'], o['address']) for o in newcomers + holders):
            place.add(e['id'])
    grown = True
    while grown:  # A holder colliding with a placed resource moves too.
        grown = False
        for e in holders:
            if e['id'] not in place and any(overlap(e['address'], o['address']) for o in on443 if o['id'] in place):
                place.add(e['id'])
                grown = True
    if not place and not any(e['id'] in current for e in found):
        return None
    chosen = [e for e in found + extra if e['id'] in place]
    if any(e['route'] is None or e['address'] is None for e in chosen):
        raise protocol.error(protocol.busy)  # Not a TLS resource a front can carry.
    taken = set(taken) | {route['port'] for _, route in current.values()}
    taken |= {e['port'] for e in (state or {}).get('runtime', [])} | {(state or {}).get('acmePort')}
    ports = {}
    with errors(protocol):
        for e in sorted(chosen, key=lambda e: e['id']):
            ports[e['id']] = current[e['id']][1]['port'] if e['id'] in current else front.allocate(e['id'], taken)
            taken.add(ports[e['id']])
        # A new front holds port 80 too: ACME of TT certificates goes through it.
        acme = (front.allocate('acme', taken)
                if state is None or (state['http'] and not state.get('acmePort'))
                else state['acmePort'])
    dropped = set(ids) | {e['id'] for e in extra}
    groups = [dict(g, routes=[r for r in g['routes'] if r['id'] not in dropped])
              for g in copy.deepcopy((state or {}).get('groups', []))]
    for e in chosen:
        group = next((g for g in groups if g['address'] == e['address']), None)
        if group is None:
            group = dict(address=e['address'], default=None, routes=[])
            groups.append(group)
        group['routes'].append(dict(id=e['id'], kind=e['route'][0], serverNames=e['route'][1], port=ports[e['id']]))
    wild = {r['id'] for g in groups if g['address'] in WILDCARDS for r in g['routes']}
    for g in groups:
        if g['default'] is not None and g['default'] not in {r['id'] for r in g['routes']} | wild:
            g['default'] = None
    groups = [g for g in groups if g['routes']]
    request = dict(enabled=True, observedHash=front.observed(state), http=state['http'] if state else True,
                   acmePort=acme, groups=groups)
    moves = [e for e in holders if e['id'] in place]
    own = {e['id'] for e in found}
    value = dict(placed={rid: port for rid, port in ports.items() if rid in own}, observedHash=front.observed(state),
                 create=state is None, required=state is None or bool(moves), install=False, new=None,
                 moves=[dict(id=e['id'], protocol=e['protocol'], address=e['listening']) for e in moves],
                 routes=[dict(id=e['id'], protocol=e['protocol'], address=e['address'], port=ports[e['id']],
                              serverNames=e['route'][1]) for e in chosen],
                 quicOff=sorted(e['id'] for e in chosen if e['quic']),
                 foreign=[dict(e.get('locator') or {}, id=e['id'], protocol=e['protocol'], port=ports[e['id']])
                          for e in extra if e['id'] in place])
    with errors(protocol):
        decoded = front.decode(json.dumps(request))
        value['changed'] = (state is None or canonical(decoded['groups']) != canonical(state['groups'])
                            or decoded['acmePort'] != state['acmePort'])
        if value['changed']:
            installed = front.version()
            if installed is not None and installed < front.MINIMUM:
                raise front.FrontError('front_unsupported')
            # 443 of a resource of ours that stops holding it (moves, is
            # deleted, changes port or address) is free once it restarted.
            releasing = {e['listening'] for e in found + extra if e['listening'] is not None and not (
                e['enabled'] and not e['deleted'] and e['port'] == front.TLS_PORT and e['id'] not in place
                and e['address'] == e['listening'])}
            groups = front.desired(decoded, front.addresses(), front.listeners(), releasing)
            value['new'] = front.state_for(decoded, groups)
            value['install'] = installed is None
    return value


def digested(value):
    """The part of a plan the fingerprint covers (not whether the package is
    still to be installed: step 0 installs it before a repeat)."""
    return {k: v for k, v in value.items() if k != 'install'}


def public(value):
    """What the device reads in the plan's ``front``."""
    return {k: value[k] for k in ('required', 'create', 'install', 'moves', 'routes', 'quicOff')}


# ------------------------------------------------------------------ the job


def path(directory, protocol, job_id):
    return directory / ('%s-front-%s.json' % (protocol.name, job_id))


def read(store, protocol, job_id):
    target = path(store.directory, protocol, job_id)
    if not target.exists():
        return None
    safe_file(target, 16777216)
    return json.loads(target.read_text())


def write(store, protocol, job_id, value):
    atomic_file(path(store.directory, protocol, job_id), canonical(value).encode())


def transactional(value):
    """Jobs whose failure puts resources and front back: the front changes
    or a resource moves behind it."""
    return bool(value) and bool(value.get('changed') or value.get('moves'))


def prepare(store, protocol, job_id, value, p):
    """Step 0: the placement and the front's snapshot, once; the haproxy
    package before any resource changes."""
    if value['required'] and p.get('front') is not True:
        raise protocol.error(protocol.busy)  # The device did not confirm the shared port.
    if read(store, protocol, job_id) is None:
        record = dict(value, requestHash=digest(p))
        if value['changed']:
            with errors(protocol), front.lock():
                record['snapshot'] = front.snapshot()
        write(store, protocol, job_id, record)
    record = read(store, protocol, job_id)
    if record['requestHash'] != digest(p):
        raise protocol.error(protocol.conflict)
    if record['changed']:
        with errors(protocol):
            front.install(job_id)
            installed = front.version()
            if installed is None or installed < front.MINIMUM:
                raise front.FrontError('front_unsupported')


def placed(store, protocol, job_id):
    record = read(store, protocol, job_id)
    if record is not None and record.get('rolledBack'):
        raise protocol.error(protocol.conflict)  # Undone: a resume would skip undone steps.
    return record['placed'] if record else {}


def by_protocol(items):
    result = {}
    for item in items:
        result.setdefault(item['protocol'], []).append(item)
    return sorted(result.items())


def finish(store, protocol, job_id):
    """The last step, after the job's own resources were written: the other
    protocol's holders move behind the front, then the front serves the new
    routes, confirmed by reading it. Whether anything changed."""
    record = read(store, protocol, job_id)
    if not record:
        return False
    for name, items in by_protocol(record.get('foreign', [])):
        adapter = importlib.import_module(ADAPTERS[name])
        if not all(item['id'] in record.get('moved', {}) for item in items):
            # What undo puts back, recorded before the first effect.
            record.setdefault('moved', {}).update(adapter.capture(store, items))
            write(store, protocol, job_id, record)
        adapter.move(store, items)  # Idempotent: a repeat finds them moved.
    if not record['changed']:
        return bool(record.get('foreign'))
    with errors(protocol), front.lock():
        if not record.get('touched'):
            record['touched'] = True
            write(store, protocol, job_id, record)

        def unit_changed():
            record['unitChanged'] = True
            write(store, protocol, job_id, record)
        front.install_state(record['new'], job_id, unit_changed)
        front.start_or_reload(bool(record.get('unitChanged')))
        front.confirm()
    return True


def undo_front(store, protocol, job_id):
    """Put the front and the other protocol's moved holders back to the
    snapshot (the protocol module then restores its own resources). The
    job's record, None when the job is not transactional."""
    record = read(store, protocol, job_id)
    if not transactional(record):
        return None
    if record.get('rolledBack'):
        return record
    with errors(protocol):
        if record.get('touched'):
            with front.lock():
                front.restore(record['snapshot'])
    moved = record.get('moved', {})
    for name, items in by_protocol(i for i in record.get('foreign', []) if i['id'] in moved):
        importlib.import_module(ADAPTERS[name]).unmove(store, items, moved)
    return record


def rolled_back(directory, protocol, job_id):
    try:
        target = path(directory, protocol, job_id)
        return target.exists() and bool(json.loads(target.read_text()).get('rolledBack'))
    except (OSError, ValueError):
        return True


def reconfigure(protocol, job_id, change):
    """Apply ``change(state)`` -> request to the front under its lock,
    confirmed by reading it; a failure restores the previous front and
    raises. None when there is no front or nothing changes, else the new
    state."""
    with errors(protocol), front.lock():
        state = front.load()
        if state is None:
            return None
        request = change(state)
        if request is None:
            return None
        request = front.decode(json.dumps(dict(request, enabled=True, observedHash=front.observed(state))))
        new = front.state_for(request, front.desired(request, front.addresses(), front.listeners()))
        if canonical(dict(new, runtime=None)) == canonical(dict(state, runtime=None)):
            return None
        old = front.snapshot()
        unit_changed = [False]
        try:
            front.install_state(new, job_id, lambda: unit_changed.__setitem__(0, True))
            front.start_or_reload(unit_changed[0])
            front.confirm()
        except front.FrontError:
            front.restore(old)
            raise
        return new


def drop_routes(protocol, job_id, ports=(), ids=()):
    """After resources were removed: the front no longer routes to them. The
    front itself stays (its last backend does not remove it)."""
    if not ports and not ids:
        return False

    def change(state):
        gone = {rid for rid, (_, route) in front.backends(state).items() if route['port'] in ports or rid in ids}
        if not gone:
            return None
        groups = [dict(g, routes=[r for r in g['routes'] if r['id'] not in gone],
                       default=None if g['default'] in gone else g['default']) for g in state['groups']]
        return dict(http=state['http'], acmePort=state['acmePort'], groups=[g for g in groups if g['routes']])
    return reconfigure(protocol, job_id, change) is not None


# ------------------------------------------------------------------ removal of the front


def _adapter(name):
    return importlib.import_module(ADAPTERS[name])


def returning(store, returns):
    """The resources a removal of the front (front.removal) puts back on
    their own address:443, as items of their protocol's adapter: id,
    protocol, ``address`` (where it binds 443 again) and ``enabled``. A route
    whose resource is gone returns nowhere."""
    items = []
    for route in returns:
        item = _adapter('tt' if route['kind'] == 'tt' else 'vless').returning(store, route)
        if item is not None:
            items.append(item)
    return items


def capture(store, items):
    """{resource id: what undo puts back} of every item, before an effect."""
    result = {}
    for name, group in by_protocol(items):
        result.update(_adapter(name).capture(store, group))
    return result


def release(store, items):
    """The items listen on their own address:443 again, confirmed by
    reading them; a repeat finds them released."""
    for name, group in by_protocol(items):
        _adapter(name).release(store, group)


def unrelease(store, items, before):
    """The released items back behind the front as captured (they leave
    their addresses before the front takes them again)."""
    for name, group in by_protocol(items):
        _adapter(name).unmove(store, group, before)
