"""VLESS behind the shared TLS front (front.py, front_join.py).

Behind the front a resource's panel row listens on 127.0.0.1:<internal
port>; its spec keeps the public address and 443 (front_join describes the
placement and the job's transaction). The vless_apply job: step 0 records the
placement and the front's snapshot (prepare), the resource steps write the
rows, the last step restarts Xray once, moves TrustTunnel holders of a shared
address and then applies the front (finish). A failure or a cancel puts the
rows, the moved TT endpoints and the front back as they were (undo),
confirmed by reading them. For a TT job this module moves VLESS rows that
hold a shared address (holders/capture/move/unmove).
"""
import copy
import json

import front
import front_join
from front_join import LOOPBACK, address_of, entry
from panel import PanelError, safe_file
import vless
from vless import MANAGED_ROOT_KEYS, VlessError, canonical, locate, marker, normal, owned_rows, restart, subset

VLESS = front_join.Protocol('vless', VlessError, 'vless_port_busy', 'vless_invalid', 'vless_conflict')
# Transports a TLS front can carry (TCP); kcp and quic are UDP.
NETWORKS = ('tcp', 'raw', 'xhttp', 'ws', 'httpupgrade', 'grpc', 'h2', 'http')


def placed_now(state=None):
    """{resource id: internal port} of the resources behind the front now."""
    return front_join.placed_now(VLESS, state)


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


def entries(p, rows, current):
    result = []
    for r in p['resources']:
        row = row_of(rows, p, r)
        listening = address_of(row.get('listen')) if holds(row) and r['id'] not in current else None
        if 'adoption' in r:
            address = current[r['id']][0] if r['id'] in current else (
                address_of(row.get('listen')) if row is not None else None)
            route = route_of_row(row) if row is not None else None
        else:
            address, route = address_of(r.get('listen')), (r.get('security'), [r.get('sni')])
        result.append(entry(r['id'], 'vless', address, r.get('port'), r.get('enabled', False), r.get('deleted', False),
                            listening, route))
    return result


def plan(store, p, rows):
    """What the front does for VLESS payload ``p`` (front_join.plan); None
    when it takes no part."""
    import tt_front
    current = front.backends(front_join.load(VLESS))
    return front_join.plan(VLESS, entries(p, rows, current), lambda: tt_front.holders(store),
                           {row.get('port') for row in rows}, {r['id'] for r in p['resources']})


digested, public, transactional = front_join.digested, front_join.public, front_join.transactional


# ------------------------------------------------------------------ the vless_apply job


def read(store, job_id):
    return front_join.read(store, VLESS, job_id)


def prepare(store, job_id, value, p):
    front_join.prepare(store, VLESS, job_id, value, p)


def placed(store, job_id):
    return front_join.placed(store, VLESS, job_id)


def finish(store, job_id):
    """The last step, after the one Xray restart: TT holders move, then the
    front serves the new routes. Whether the front changed."""
    return front_join.finish(store, VLESS, job_id)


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
    record = front_join.undo_front(store, VLESS, job_id)
    if record is None:
        return None
    if record.get('rolledBack'):
        return record['status']
    backup = store.directory / ('vless-backup-' + job_id + '.json')
    safe_file(backup, 16777216)
    saved = json.loads(backup.read_text())
    before_rows = saved.get('rows', [])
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
    front_join.write(store, VLESS, job_id, record)
    return record['status']


def rolled_back(directory, job_id):
    return front_join.rolled_back(directory, VLESS, job_id)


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
    return front_join.drop_routes(VLESS, job_id, ports=ports)


# ------------------------------------------------------------------ rows moved by a TT job


def holders(store):
    """VLESS rows of ours that hold an address:443 directly, as entries of a
    TT plan. A panel that cannot be read lists none: its 443 stays a busy
    port, as without the front."""
    saved = {rid: v for rid, v in owned_rows(store).items() if not v.get('deleted') and v.get('panelId')}
    names = {marker(v['workspaceId'], rid): rid for rid, v in saved.items() if not v.get('adopted')}
    adopted = resource_ids(store)
    result = []
    for panel_id in sorted({v['panelId'] for v in saved.values()}):
        try:
            rows = vless.panel_for(store, panel_id).call('/panel/api/inbounds/list')
        except (VlessError, PanelError, OSError, ValueError):
            continue
        for row in rows if isinstance(rows, list) else []:
            rid = names.get(row.get('remark')) or adopted.get(str(row.get('id')))
            if rid is None or saved.get(rid, {}).get('panelId') != panel_id or not holds(row):
                continue
            address = address_of(row.get('listen'))
            result.append(entry(rid, 'vless', address, front.TLS_PORT, listening=address, route=route_of_row(row),
                                locator=dict(panelId=panel_id)))
    return result


def _rows(store, items):
    """(api, {resource id: its row now}) of one panel's items."""
    api = vless.panel_for(store, items[0]['panelId'])
    rows = api.call('/panel/api/inbounds/list')
    if not isinstance(rows, list):
        raise VlessError('vless_api_failed')
    saved = owned_rows(store)
    adopted = {rid: source for source, rid in resource_ids(store).items()}
    found = {}
    for item in items:
        rid, record = item['id'], saved.get(item['id'], {})
        if rid in adopted:
            found[rid] = next((row for row in rows if str(row.get('id')) == adopted[rid]), None)
        else:
            found[rid] = locate(rows, record.get('workspaceId', ''), rid)
    return api, found


def capture(store, items):
    """The rows as they are before a move, for undo."""
    result = {}
    for panel_id in sorted({i['panelId'] for i in items}):
        _, found = _rows(store, [i for i in items if i['panelId'] == panel_id])
        result.update({rid: row for rid, row in found.items() if row is not None})
    return result


def _converge(store, items, wanted):
    """Rows to ``wanted(item, row)`` with one Xray restart per panel,
    confirmed by reading them back."""
    from panel_clients import converge
    for panel_id in sorted({i['panelId'] for i in items}):
        group = [i for i in items if i['panelId'] == panel_id]
        api, found = _rows(store, group)
        for item in group:
            row = found[item['id']]
            if row is None:
                raise VlessError('vless_conflict')
            target = wanted(item, row)
            if not subset(normal(target), normal(row)):
                converge(api, row['id'], target, before=row)
        restart(api)  # Also on a repeat: Xray rebinds what the panel holds.
        _, found = _rows(store, group)
        if any(found[i['id']] is None or not subset(normal(wanted(i, found[i['id']])), normal(found[i['id']]))
               for i in group):
            raise VlessError('vless_api_failed')
        _observed(store, api, {i['id']: found[i['id']] for i in group})


def _observed(store, api, rows):
    """The registry's last observation of rows this module wrote: the next
    VLESS plan takes them as ours, not as a foreign edit. Adopted rows keep
    their own fingerprints (managed_existing)."""
    saved = owned_rows(store)
    for rid, row in sorted(rows.items()):
        record = saved.get(rid)
        if record is None or record.get('adopted') or not record.get('observedHash'):
            continue
        detail = api.call('/panel/api/inbounds/get/%d' % row['id'])
        if not isinstance(detail, dict) or detail.get('id') != row['id']:
            raise VlessError('vless_api_failed')
        digest = vless.digest(normal(detail))
        if record['observedHash'] != digest:
            with store.db:
                store.db.execute('INSERT INTO vless_resources VALUES (?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data',
                                 (rid, canonical(dict(record, observedHash=digest))))


def move(store, items):
    """Rows of a TT job's plan to 127.0.0.1:<internal port>."""
    _converge(store, items, lambda item, row: dict(row, listen=LOOPBACK, port=item['port']))


def returning(store, route):
    """The item of a removal of the front for one route: the row listens on
    its spec's address again (an adopted one, without a listen of its own
    in the spec, on its group's address)."""
    saved = owned_rows(store).get(route['id'])
    if saved is None or saved.get('deleted') or not saved.get('panelId'):
        return None
    spec = saved.get('spec', {})
    listen = spec['listen'] if 'listen' in spec else route['address']
    return dict(id=route['id'], protocol='vless', panelId=saved['panelId'], listen=listen,
                address=address_of(listen), enabled=bool(spec.get('enabled', True)))


def release(store, items):
    """Rows of a removal of the front back to <address>:443, one Xray
    restart per panel."""
    _converge(store, items, lambda item, row: dict(row, listen=item['listen'], port=front.TLS_PORT))


def unmove(store, items, before):
    """The moved rows back as captured."""
    _converge(store, items, lambda item, row: restorable(before[item['id']], row))
