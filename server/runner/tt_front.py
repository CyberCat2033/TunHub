"""TrustTunnel behind the shared TLS front (front.py, front_join.py).

Behind the front a native endpoint listens on 127.0.0.1:<internal port> over
TCP only (HTTP/1.1 and HTTP/2): QUIC is off there, and the plan names the
endpoints that lose it (``quicOff``). Its spec keeps the public address and
443, so client profiles do not change; its record says ``placed``. The front
routes it by its domain. The tt_apply job: step 0 records the placement and
the front's snapshot (prepare), the resource steps write the endpoints, the
last step moves VLESS holders of a shared address and applies the front
(finish). A failure or a cancel puts the endpoints, the moved rows and the
front back (undo), confirmed by reading them. For a VLESS job this module
moves TT endpoints that hold a shared address (holders/capture/move/unmove).

Adopted endpoints (managed_tt) stay where their own configs put them: one on
a shared address:443 is a busy port, as without the front.
"""
import base64
import hashlib
import json

import front
import front_join
from front_join import LOOPBACK, address_of, entry
from panel import atomic_file, safe_file
from tt_common import TtError, address, canonical, lock, split_address, toml_bytes, toml_loads
import tt
import tt_certificates as certificates

TT = front_join.Protocol('tt', TtError, 'tt_port_busy', 'tt_invalid', 'tt_conflict')


def holding(saved):
    """The address a TT record holds 443 on directly now, else None."""
    spec = saved.get('spec', {})
    if saved.get('placed') or spec.get('deleted') or not spec.get('enabled') or spec.get('port') != front.TLS_PORT:
        return None
    if not saved.get('adopted') and not tt.active(tt.unit_for(spec['id'])):
        return None
    return address_of(spec.get('listen'))


def entries(p, saved):
    result = []
    for r in p['resources']:
        old = saved.get(r['id'])
        if 'adoption' in r:
            # An adopted endpoint runs where its own config says: it holds
            # 443 there, never moves (route None), and is no newcomer.
            enabled = r.get('enabled') and not r.get('deleted') and r.get('port') == front.TLS_PORT
            listening, route = (address_of(r.get('listen')) if enabled else None), None
        else:
            listening, route = (holding(old) if old else None), ('tt', [r['domain']])
        result.append(entry(r['id'], 'tt', address_of(r.get('listen')), r.get('port'), r.get('enabled', False),
                            r.get('deleted', False),
                            listening, route, quic=bool(r.get('quic'))))
    return result


def plan(store, p, saved):
    """What the front does for TT payload ``p`` (front_join.plan); None when
    it takes no part."""
    import vless_front
    taken = {v.get('spec', {}).get('port') for v in saved.values()} | {v.get('placed') for v in saved.values()}
    return front_join.plan(TT, entries(p, saved), lambda: vless_front.holders(store), taken,
                           {r['id'] for r in p['resources']})


digested, public, transactional = front_join.digested, front_join.public, front_join.transactional


def read(store, job_id):
    """The job's front record."""
    return front_join.read(store, TT, job_id)


def prepare(store, job_id, value, p):
    front_join.prepare(store, TT, job_id, value, p)


def placed(store, job_id):
    return front_join.placed(store, TT, job_id)


def finish(store, job_id):
    return front_join.finish(store, TT, job_id)


def undo(store, job_id, p):
    """Put the front, VLESS rows it moved and the job's native endpoints back
    to the snapshot after a failure or a cancel. None when the job is not
    transactional; else 'failed', or 'partially_applied' when an adopted
    endpoint's credentials stay as applied. Raises when the restored state
    cannot be confirmed."""
    record = front_join.undo_front(store, TT, job_id)
    if record is None:
        return None
    if record.get('rolledBack'):
        return record['status']
    backup = store.directory / ('tt-backup-' + job_id + '.json')
    safe_file(backup, 16777216)
    saved = json.loads(backup.read_text())
    records = saved.get('records', {})
    for r in p['resources']:
        if 'adoption' in r:
            continue
        old = records.get(r['id'])
        if not tt.restored(r['id'], old):
            tt.restore_endpoint(r['id'], old, saved.get('files', {}).get(r['id']) or [None] * 4)
        (store.directory / ('tt-intent-' + job_id + '-' + r['id'] + '.json')).unlink(missing_ok=True)
    workspace = p['workspaceId']
    with store.db:
        for rid, value in tt.owned(store).items():
            if value.get('workspaceId') == workspace:
                store.db.execute('DELETE FROM tt_resources WHERE id=?', (rid,))
        for rid, value in records.items():
            if isinstance(value, dict) and value.get('workspaceId') == workspace:
                store.db.execute('INSERT OR REPLACE INTO tt_resources VALUES (?,?)', (rid, canonical(value)))
    adopted = any('adoption' in r for r in p['resources'])
    record.update(rolledBack=True, status='partially_applied' if adopted else 'failed')
    front_join.write(store, TT, job_id, record)
    return record['status']


def rolled_back(directory, job_id):
    return front_join.rolled_back(directory, TT, job_id)


# ------------------------------------------------------------------ external views


def listen_address(rid):
    """(host, port) the endpoint's config listens on now."""
    return split_address(toml_loads(read_file(tt.paths(rid)[0]).decode())['listen_address'])


def read_file(path):
    return tt.read(path)


def annotate(observation, saved):
    """A native endpoint behind the front: its internal port under
    ``front``. One whose listen address was changed by hand keeps it and
    says ``front.drift`` (not corrected)."""
    observation['front'] = dict(port=saved['placed'])
    if observation['confirmed']:
        return
    try:
        moved = listen_address(saved['spec']['id']) != (LOOPBACK, saved['placed'])
    except (TtError, OSError, ValueError, KeyError):
        moved = True
    if moved:
        observation['front']['drift'] = True


# ------------------------------------------------------------------ endpoints moved by a VLESS job


def holders(store):
    """TT endpoints of ours that hold an address:443 directly, as entries of
    a VLESS plan. An adopted one cannot be carried (route None)."""
    result = []
    for rid, saved in sorted(tt.owned(store).items()):
        listening = holding(saved)
        if listening is not None:
            route = None if saved.get('adopted') else ('tt', [saved['spec']['domain']])
            result.append(entry(rid, 'tt', listening, front.TLS_PORT, listening=listening, route=route,
                                quic=bool(saved['spec'].get('quic'))))
    return result


def capture(store, items):
    """Records and settings files before a move, for undo."""
    saved = tt.owned(store)
    return {i['id']: dict(record=saved[i['id']], settings=base64.b64encode(read_file(tt.paths(i['id'])[0])).decode())
            for i in items}


def _rebind(store, rid, raw, record):
    """Write the settings file and the record, restart (a disabled endpoint
    stays stopped), confirm."""
    from tt_common import mkdir
    path = tt.paths(rid)[0]
    mkdir(path.parent)
    atomic_file(path, raw, 0o600)
    with store.db:
        store.db.execute('INSERT INTO tt_resources VALUES (?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data',
                         (rid, canonical(record)))
    unit = tt.unit_for(rid)
    host, port, _ = tt.listens(record)
    certificates.move_listener(unit, host, port)
    if record['spec']['enabled'] and not record['spec'].get('deleted'):
        tt.run(['/usr/bin/systemctl', 'restart', unit], timeout=60)
    if not tt.confirmed(record):
        raise TtError('tt_failed')


def _relisten(store, rid, placed):
    """The endpoint to 127.0.0.1:``placed`` behind the front, or with None
    back to its spec's address:port. Either way without QUIC (it does not
    come back by itself) and with only the listener changed: the rest of
    the file, the common exit (client_egress) included, stays as the TT
    writers keep it."""
    saved = tt.owned(store)[rid]
    if saved.get('placed') == placed and tt.confirmed(saved):
        return  # A repeat: already there.
    vpn = toml_loads(read_file(tt.paths(rid)[0]).decode())
    host, port, _ = tt.bound(saved['spec'], placed)
    vpn['listen_address'] = address(host, port)
    vpn.get('listen_protocols', {}).pop('quic', None)
    from client_egress import effective_forward
    effective_forward(vpn)
    raw = toml_bytes(vpn)
    hashes = list(saved['hashes'])
    hashes[0] = hashlib.sha256(raw).hexdigest()
    record = {k: v for k, v in saved.items() if k != 'placed'}
    if placed:
        record['placed'] = placed
    _rebind(store, rid, raw, dict(record, hashes=hashes))


def move(store, items):
    """Endpoints of a VLESS job's plan to 127.0.0.1:<internal port> without
    QUIC."""
    with lock():
        for item in items:
            _relisten(store, item['id'], item['port'])


def returning(store, route):
    """The item of a removal of the front for one route."""
    saved = tt.owned(store).get(route['id'])
    if saved is None or saved['spec'].get('deleted') or saved.get('adopted'):
        return None
    spec = saved['spec']
    return dict(id=route['id'], protocol='tt', address=address_of(spec['listen']), enabled=bool(spec['enabled']))


def release(store, items):
    """Endpoints of a removal of the front back to their own address:443
    over TCP; QUIC stays off (the spec of an endpoint behind the front says
    quic=false)."""
    with lock():
        for item in items:
            _relisten(store, item['id'], None)


def unmove(store, items, before):
    """The moved endpoints back as captured."""
    with lock():
        for item in items:
            old = before[item['id']]
            current = tt.owned(store).get(item['id'])
            if current is not None and canonical(current) == canonical(old['record']) and tt.confirmed(current):
                continue
            _rebind(store, item['id'], base64.b64decode(old['settings']), old['record'])
