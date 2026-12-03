"""VLESS behind the shared TLS front (front.py).

A resource keeps its own address and port 443 in its spec: that is what
clients reach (endpoint/externalPort). Behind the front its panel row listens
on 127.0.0.1:<internal port> instead. The front state (front.json) records
which resources are behind it: one route per resource id, in the group of its
address (0.0.0.0/:: for a wildcard one), with the internal port.

A VLESS plan decides the placement (plan): a resource with a route stays
behind the front; with a front on the server a new resource on 443 goes
behind it; without one, resources of ours colliding on an address:443 need
it, and so does every resource of ours that holds a colliding address (a
"move", like the front's creation only with the device's confirmation).
The vless_apply job is the transaction: step 0 records the placement and the
front's snapshot (prepare), the resource steps write the rows, the last step
restarts Xray once and then applies the front (finish). A failure or a
cancel puts the rows and the front back as they were (undo), confirmed by
reading both.
"""
import copy
import ipaddress
import json

import front
from panel import PanelError, atomic_file, safe_file
from vless import (MANAGED_ROOT_KEYS, VlessError, _wild, canonical, digest, locate, normal, owned_rows,
                   restart, subset)

LOOPBACK = '127.0.0.1'
WILDCARDS = ('0.0.0.0', '::')
# Transports a TLS front can carry (TCP); kcp and quic are UDP.
NETWORKS = ('tcp', 'raw', 'xhttp', 'ws', 'httpupgrade', 'grpc', 'h2', 'http')


class errors:
    """Front failures as job errors: the vless job handles VlessError codes."""

    def __enter__(self):
        return self

    def __exit__(self, kind, error, trace):
        if isinstance(error, front.FrontError):
            raise VlessError('vless_invalid' if error.code == 'invalid' else error.code) from None
        return False


def load():
    with errors():
        try:
            return front.load()
        except (OSError, ValueError, PanelError):
            raise VlessError('front_failed') from None


def placed_now(state=None):
    """{resource id: internal port} of the resources behind the front now."""
    state = load() if state is None else state
    return {rid: route['port'] for rid, (_, route) in front.backends(state).items()}


def address_of(value):
    value = _wild(value)
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value


def row_of(rows, p, r):
    if 'adoption' in r:
        return next((row for row in rows if str(row.get('id')) == r['adoption']['sourceId']), None)
    return locate(rows, p['workspaceId'], r['id'])


def stream_of(row):
    stream = normal(row).get('streamSettings')
    return stream if isinstance(stream, dict) else {}


def route_of_row(row):
    """(kind, server names) the front routes an inbound row by, None when
    it is no TCP TLS inbound a front can carry."""
    stream = stream_of(row)
    security, network = stream.get('security'), stream.get('network', 'tcp')
    if network not in NETWORKS:
        return None
    if security == 'reality':
        names = (stream.get('realitySettings') or {}).get('serverNames') or []
    elif security == 'tls':
        names = [(stream.get('tlsSettings') or {}).get('serverName') or '']
    else:
        return None
    names = [n for n in names if isinstance(n, str)]
    if not any(names) or len(names) > front.MAX_NAMES:
        return None  # No SNI to route by.
    return security, names


def holds(row):
    """The enabled row listens on a public address (or a wildcard) at 443."""
    return (row is not None and bool(row.get('enable')) and row.get('port') == front.TLS_PORT
            and address_of(row.get('listen')) != LOOPBACK)


def overlap(a, b):
    if a is None or b is None:
        return False
    if a == b or '::' in (a, b):
        return True
    if '0.0.0.0' in (a, b):
        return ':' not in (b if a == '0.0.0.0' else a)  # The IPv4 wildcard covers IPv4 only.
    return False


def entries(p, rows, current):
    result = []
    for r in p['resources']:
        row = row_of(rows, p, r)
        e = dict(id=r['id'], row=row, deleted=r.get('deleted', False), enabled=r.get('enabled', False), port=r.get('port'))
        if 'adoption' in r:
            e['address'] = current[r['id']][0] if r['id'] in current else (
                address_of(row.get('listen')) if row is not None else None)
            e['route'] = route_of_row(row) if row is not None else None
        else:
            e['address'] = address_of(r.get('listen'))
            e['route'] = (r.get('security'), [r.get('sni')])
        e['holder'] = holds(row) and r['id'] not in current
        result.append(e)
    return result


def plan(store, p, rows):
    """What the front does for VLESS payload ``p``; None when it takes no
    part (no front and no resource that needs one): the plan is then the
    plan of a server without the front, byte for byte."""
    state = load()
    current = front.backends(state)
    found = entries(p, rows, current)
    on443 = [e for e in found if not e['deleted'] and e['port'] == front.TLS_PORT]
    place = {e['id'] for e in on443 if e['id'] in current}
    newcomers = [e for e in on443 if e['enabled'] and e['id'] not in current and not e['holder']]
    holders = [e for e in on443 if e['enabled'] and e['holder']]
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
    chosen = [e for e in found if e['id'] in place]
    if any(e['route'] is None or e['address'] is None for e in chosen):
        raise VlessError('vless_port_busy')  # Not a TLS inbound a front can carry.
    taken = {row.get('port') for row in rows} | {route['port'] for _, route in current.values()}
    taken |= {e['port'] for e in (state or {}).get('runtime', [])} | {(state or {}).get('acmePort')}
    ports = {}
    with errors():
        for e in sorted(chosen, key=lambda e: e['id']):
            ports[e['id']] = current[e['id']][1]['port'] if e['id'] in current else front.allocate(e['id'], taken)
            taken.add(ports[e['id']])
    ids = {r['id'] for r in p['resources']}
    groups = [dict(g, routes=[r for r in g['routes'] if r['id'] not in ids]) for g in copy.deepcopy((state or {}).get('groups', []))]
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
    request = dict(enabled=True, observedHash=front.observed(state), http=(state or {}).get('http', False),
                   acmePort=(state or {}).get('acmePort', 0), groups=groups)
    moves = [e for e in holders if e['id'] in place]
    value = dict(placed=ports, observedHash=front.observed(state), create=state is None,
                 required=state is None or bool(moves), install=False, new=None,
                 moves=[dict(id=e['id'], address=address_of(e['row'].get('listen'))) for e in moves],
                 routes=[dict(id=e['id'], address=e['address'], port=ports[e['id']], serverNames=e['route'][1])
                         for e in chosen])
    with errors():
        decoded = front.decode(json.dumps(request))
        value['changed'] = state is None or canonical(decoded['groups']) != canonical(state['groups'])
        if value['changed']:
            installed = front.version()
            if installed is not None and installed < front.MINIMUM:
                raise front.FrontError('front_unsupported')
            # 443 of a row of ours that stops holding it (moves, is deleted,
            # changes port or address) is free once Xray restarted.
            releasing = set()
            for e in found:
                stays = (e['enabled'] and not e['deleted'] and e['port'] == front.TLS_PORT and e['id'] not in place
                         and e['address'] == address_of((e['row'] or {}).get('listen')))
                if holds(e['row']) and not stays:
                    releasing.add(address_of(e['row'].get('listen')))
            groups = front.desired(decoded, front.addresses(), front.listeners(), releasing)
            value['new'] = front.state_for(decoded, groups)
            value['install'] = installed is None
    return value


def digested(value):
    """The part of a plan the fingerprint covers (not whether the package is
    still to be installed: step 0 installs it before a repeat)."""
    return {k: v for k, v in value.items() if k != 'install'}


def public(value):
    """What the device reads in vlessPlan.front."""
    return {k: value[k] for k in ('required', 'create', 'install', 'moves', 'routes')}


# ------------------------------------------------------------------ the vless_apply job


def path(store, job_id):
    return store.directory / ('vless-front-' + job_id + '.json')


def read(store, job_id):
    target = path(store, job_id)
    if not target.exists():
        return None
    safe_file(target, 16777216)
    return json.loads(target.read_text())


def write(store, job_id, value):
    atomic_file(path(store, job_id), canonical(value).encode())


def transactional(value):
    """Jobs whose failure puts rows and front back: the front changes or a
    resource moves behind it."""
    return bool(value) and bool(value.get('changed') or value.get('moves'))


def prepare(store, job_id, value, p):
    """Step 0: the placement and the front's snapshot, once; the haproxy
    package before any row changes."""
    if value['required'] and p.get('front') is not True:
        raise VlessError('vless_port_busy')  # The device did not confirm the shared port.
    if read(store, job_id) is None:
        record = dict(value, requestHash=digest(p))
        if value['changed']:
            with errors(), front.lock():
                record['snapshot'] = front.snapshot()
        write(store, job_id, record)
    record = read(store, job_id)
    if record['requestHash'] != digest(p):
        raise VlessError('vless_conflict')
    if record['changed']:
        with errors():
            front.install(job_id)
            installed = front.version()
            if installed is None or installed < front.MINIMUM:
                raise front.FrontError('front_unsupported')


def placed(store, job_id):
    record = read(store, job_id)
    if record is not None and record.get('rolledBack'):
        raise VlessError('vless_conflict')  # Undone: a resume would skip undone steps.
    return record['placed'] if record else {}


def finish(store, job_id):
    """The last step, after the one Xray restart: the front serves the new
    routes, confirmed by reading it. Whether the front changed."""
    record = read(store, job_id)
    if not record or not record['changed']:
        return False
    with errors(), front.lock():
        if not record.get('touched'):
            record['touched'] = True
            write(store, job_id, record)

        def unit_changed():
            record['unitChanged'] = True
            write(store, job_id, record)
        front.install_state(record['new'], job_id, unit_changed)
        front.start_or_reload(bool(record.get('unitChanged')))
        front.confirm()
    return True


def restorable(before, now):
    """``now`` with the fields TunHub writes put back as ``before`` had them
    (counters and other panel columns stay as they are now)."""
    return {**now, **{k: copy.deepcopy(before[k]) for k in MANAGED_ROOT_KEYS if k in before}}


def undo(store, job_id, p, api):
    """Put the front and the job's rows back to the snapshot after a failure
    or a cancel. None when the job is not transactional (the old recovery
    applies); else 'failed', or 'partially_applied' when a deletion cannot be
    undone (a re-added inbound would get another id). Raises when the
    restored state cannot be confirmed."""
    record = read(store, job_id)
    if not transactional(record):
        return None
    if record.get('rolledBack'):
        return record['status']
    backup = store.directory / ('vless-backup-' + job_id + '.json')
    safe_file(backup, 16777216)
    saved = json.loads(backup.read_text())
    before_rows = saved.get('rows', [])
    with errors():
        if record.get('touched'):
            with front.lock():
                front.restore(record['snapshot'])
    from panel_clients import converge
    lost, wanted = False, {}
    rows = api.call('/panel/api/inbounds/list')
    for r in p['resources']:
        before, now = row_of(before_rows, p, r), row_of(rows, p, r)
        if before is None and now is not None:
            api.call('/panel/api/inbounds/del/%d' % now['id'], {})
        elif before is not None and now is None:
            lost = True
        elif before is not None and not subset(normal(restorable(before, now)), normal(now)):
            converge(api, now['id'], restorable(before, now), before=now)
        if before is not None and now is not None:
            wanted[r['id']] = restorable(before, now)
    restart(api)
    rows = api.call('/panel/api/inbounds/list')
    for r in p['resources']:
        now = row_of(rows, p, r)
        if r['id'] in wanted and (now is None or not subset(normal(wanted[r['id']]), normal(now))):
            raise VlessError('vless_api_failed')
        if r['id'] not in wanted and row_of(before_rows, p, r) is None and now is not None:
            raise VlessError('vless_api_failed')
    workspace = p['workspaceId']
    with store.db:
        for rid, value in owned_rows(store).items():
            if value.get('workspaceId') == workspace:
                store.db.execute('DELETE FROM vless_resources WHERE id=?', (rid,))
        for rid, value in saved.get('resources', {}).items():
            if isinstance(value, dict) and value.get('workspaceId') == workspace:
                store.db.execute('INSERT OR REPLACE INTO vless_resources VALUES (?,?)', (rid, canonical(value)))
    record.update(rolledBack=True, status='partially_applied' if lost else 'failed')
    write(store, job_id, record)
    return record['status']


def rolled_back(directory, job_id):
    try:
        target = directory / ('vless-front-' + job_id + '.json')
        return target.exists() and bool(json.loads(target.read_text()).get('rolledBack'))
    except (OSError, ValueError):
        return True


# ------------------------------------------------------------------ external views


def drift(row, port):
    """A row behind the front no longer listens where its route points."""
    return row is not None and (address_of(row.get('listen')) != LOOPBACK or row.get('port') != port)


def resource_ids(store):
    """{panel inbound id (str): resource id} of adopted VLESS resources."""
    return {str(v['spec']['adoption']['sourceId']): rid for rid, v in owned_rows(store).items()
            if v.get('adopted') and not v.get('deleted') and 'adoption' in v.get('spec', {})}


def discovery(store, panels):
    """Inbounds behind the front as clients reach them: the group's address
    and 443, with the internal port under ``front``. One whose listen or port
    was changed in 3x-ui keeps what it has and says ``front.drift``."""
    try:
        state = front.load()
    except (OSError, ValueError, front.FrontError, PanelError):
        return
    current = front.backends(state)
    if not current:
        return
    adopted = resource_ids(store)
    for panel in panels:
        for inbound in panel.get('inbounds', []):
            name = str(inbound.get('name') or '')
            rid = name.split(':')[-1] if name.startswith('TunHub:') else adopted.get(str(inbound.get('id')))
            if rid not in current:
                continue
            address, route = current[rid]
            inbound['front'] = dict(port=route['port'])
            if drift(dict(listen=inbound.get('listen'), port=inbound.get('port')), route['port']):
                inbound['front']['drift'] = True
            else:
                inbound.update(listen=address, port=front.TLS_PORT)


def backend_route(row, state=None):
    """The route of the front this panel row serves (by its loopback port),
    None when it is not behind the front."""
    if row is None or address_of(row.get('listen')) != LOOPBACK:
        return None
    try:
        state = front.load() if state is None else state
    except (OSError, ValueError, front.FrontError, PanelError):
        return None
    return next((route for _, route in front.backends(state).values() if route['port'] == row.get('port')), None)


def public_port(row):
    """The port clients use for this panel row: 443 behind the front."""
    return front.TLS_PORT if backend_route(row) is not None else row.get('port')


def drop_routes(job_id, ports):
    """After inbounds were removed: the front no longer routes to their
    ports. The front itself stays (its last backend does not remove it). A
    failure restores the front's snapshot and raises."""
    if not ports:
        return False
    with errors(), front.lock():
        state = front.load()
        gone = {rid for rid, (_, route) in front.backends(state).items() if route['port'] in ports}
        if not gone:
            return False
        groups = [dict(g, routes=[r for r in g['routes'] if r['id'] not in gone],
                       default=None if g['default'] in gone else g['default']) for g in state['groups']]
        request = front.decode(json.dumps(dict(enabled=True, observedHash=front.observed(state), http=state['http'],
                                               acmePort=state['acmePort'], groups=[g for g in groups if g['routes']])))
        new = front.state_for(request, front.desired(request, front.addresses(), front.listeners()))
        old = front.snapshot()
        try:
            front.install_state(new, job_id)
            front.start_or_reload(False)
            front.confirm()
        except front.FrontError:
            front.restore(old)
            raise
    return True
