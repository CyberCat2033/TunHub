import concurrent.futures
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'server/runner'))
from contract import validate_request, SCHEMA
from runner import Store, strict_json


def has_unit(hashes):
    # Releases before the product rename keyed the unit by their own name.
    return any(name.endswith('-runner.service') for name in hashes)


def submit(number=1, count=3):
    return dict(version=1, action='submit', id=f'{number:032x}', kind='diagnostic', count=count, interval=1)


def setUpModule():
    # Hermetic apt jobs: systemctl/systemd-run/dpkg-query of the host never
    # answer here (a CI runner has a real systemd); a failed command is what
    # an isolated host reports.
    import subprocess as _subprocess
    patcher = patch('apt.run_command', side_effect=lambda args, *a, **k: _subprocess.CompletedProcess(args, 1, b'', b''))
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)
    # A fresh CI VM may be younger than BOOT_GRACE: stale-job logic must not
    # depend on the host uptime.
    grace = patch('runner.BOOT_GRACE', 0)
    grace.start()
    unittest.addModuleCleanup(grace.stop)


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        self.store = Store(self.directory)
    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_job_shows_running_while_its_first_traffic_reading_runs(self):
        import traffic
        self.assertEqual(self.store.request(submit(count=1))['code'], 'ok')
        seen = []
        def reading(store):
            row = store.db.execute('SELECT status FROM jobs').fetchone()
            events = [json.loads(r[0])['code'] for r in store.db.execute('SELECT event FROM events')]
            seen.append((row[0], events[-1]))
        with patch.object(traffic, 'safe_sample', reading):
            for _ in range(3):
                self.store.tick()
        # Read once, before the first step, with the job already running.
        self.assertEqual(seen, [('running', 'running')])

    def test_strict_request_contract(self):
        req = submit()
        for invalid in ({**req, 'id': '../../etc/passwd'}, {**req, 'count': True}, {**req, 'count': 61}, {**req, 'interval': 0}, {**req, 'shell': 'id'}, {**req, 'kind': 'shell'}, {**req, 'version': 2}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                validate_request(invalid)
        with self.assertRaises(ValueError):
            strict_json('{"version":1,"version":2}')
        self.assertEqual(self.store.db.execute('SELECT COUNT(*) FROM jobs').fetchone()[0], 0)

    def test_any_verified_predecessor_is_upgradeable(self):
        path = Path(__file__).resolve().parents[2] / 'server/runner/runner_inspect.py'
        spec = importlib.util.spec_from_file_location('runner_inspector_fixture', path)
        inspector = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(inspector)
        predecessors = [
            {'release': 'a' * 64, 'hashes': {'tunhub-runner.service': 'unit-a'}},
            {'release': 'b' * 64, 'hashes': {'tunhub-runner.service': 'unit-b'}},
        ]
        self.assertEqual(inspector.predecessor_for_unit(predecessors, 'unit-a'), predecessors[0])
        self.assertIsNone(inspector.predecessor_for_unit(predecessors, 'unknown'))

    def test_v29_predecessor_manifests_valid(self):
        schema_path = Path(__file__).resolve().parents[2] / 'schemas/runner-predecessor-v29.json'
        manifests = json.loads(schema_path.read_text())
        self.assertIsInstance(manifests, list)
        self.assertEqual(len(manifests), 3)
        for m in manifests:
            self.assertIn('release', m)
            self.assertIn('hashes', m)
            self.assertEqual(len(m['release']), 64)
            expected = hashlib.sha256(json.dumps(m['hashes'], sort_keys=True).encode()).hexdigest()
            self.assertEqual(m['release'], expected)
            self.assertTrue(has_unit(m['hashes']))
            self.assertIn('runner.py', m['hashes'])

    def test_v30_predecessor_manifests_valid(self):
        schema_path = Path(__file__).resolve().parents[2] / 'schemas/runner-predecessor-v30.json'
        manifests = json.loads(schema_path.read_text())
        self.assertIsInstance(manifests, list)
        self.assertEqual(len(manifests), 1)
        for m in manifests:
            self.assertIn('release', m)
            self.assertIn('hashes', m)
            self.assertEqual(len(m['release']), 64)
            expected = hashlib.sha256(json.dumps(m['hashes'], sort_keys=True).encode()).hexdigest()
            self.assertEqual(m['release'], expected)
            self.assertTrue(has_unit(m['hashes']))
            self.assertIn('runner.py', m['hashes'])

    def test_v31_predecessor_manifests_valid(self):
        schema_path = Path(__file__).resolve().parents[2] / 'schemas/runner-predecessor-v31.json'
        manifests = json.loads(schema_path.read_text())
        self.assertIsInstance(manifests, list)
        self.assertEqual(len(manifests), 2)
        for m in manifests:
            self.assertIn('release', m)
            self.assertIn('hashes', m)
            self.assertEqual(len(m['release']), 64)
            expected = hashlib.sha256(json.dumps(m['hashes'], sort_keys=True).encode()).hexdigest()
            self.assertEqual(m['release'], expected)
            self.assertTrue(has_unit(m['hashes']))
            self.assertIn('runner.py', m['hashes'])

    def test_v32_predecessor_manifests_valid(self):
        schema_path = Path(__file__).resolve().parents[2] / 'schemas/runner-predecessor-v32.json'
        manifests = json.loads(schema_path.read_text())
        self.assertIsInstance(manifests, list)
        self.assertEqual(len(manifests), 1)
        for m in manifests:
            self.assertIn('release', m)
            self.assertIn('hashes', m)
            self.assertEqual(len(m['release']), 64)
            expected = hashlib.sha256(json.dumps(m['hashes'], sort_keys=True).encode()).hexdigest()
            self.assertEqual(m['release'], expected)
            self.assertTrue(has_unit(m['hashes']))
            self.assertIn('runner.py', m['hashes'])

    def test_v33_predecessor_manifests_valid(self):
        schema_path = Path(__file__).resolve().parents[2] / 'schemas/runner-predecessor-v33.json'
        manifests = json.loads(schema_path.read_text())
        self.assertIsInstance(manifests, list)
        self.assertEqual(len(manifests), 1)
        for m in manifests:
            self.assertIn('release', m)
            self.assertIn('hashes', m)
            self.assertEqual(len(m['release']), 64)
            expected = hashlib.sha256(json.dumps(m['hashes'], sort_keys=True).encode()).hexdigest()
            self.assertEqual(m['release'], expected)
            self.assertTrue(has_unit(m['hashes']))
            self.assertIn('runner.py', m['hashes'])

    def test_v34_predecessor_manifests_valid(self):
        schema_path = Path(__file__).resolve().parents[2] / 'schemas/runner-predecessor-v34.json'
        manifests = json.loads(schema_path.read_text())
        self.assertIsInstance(manifests, list)
        self.assertEqual(len(manifests), 1)
        for m in manifests:
            self.assertIn('release', m)
            self.assertIn('hashes', m)
            self.assertEqual(len(m['release']), 64)
            expected = hashlib.sha256(json.dumps(m['hashes'], sort_keys=True).encode()).hexdigest()
            self.assertEqual(m['release'], expected)
            self.assertTrue(has_unit(m['hashes']))
            self.assertIn('runner.py', m['hashes'])

    def test_v35_predecessor_manifests_valid(self):
        schema_path = Path(__file__).resolve().parents[2] / 'schemas/runner-predecessor-v35.json'
        manifests = json.loads(schema_path.read_text())
        self.assertIsInstance(manifests, list)
        self.assertEqual(len(manifests), 1)
        for m in manifests:
            self.assertIn('release', m)
            self.assertIn('hashes', m)
            self.assertEqual(len(m['release']), 64)
            expected = hashlib.sha256(json.dumps(m['hashes'], sort_keys=True).encode()).hexdigest()
            self.assertEqual(m['release'], expected)
            self.assertTrue(has_unit(m['hashes']))
            self.assertIn('runner.py', m['hashes'])

    def test_v36_predecessor_manifests_valid(self):
        schema_path = Path(__file__).resolve().parents[2] / 'schemas/runner-predecessor-v36.json'
        manifests = json.loads(schema_path.read_text())
        self.assertIsInstance(manifests, list)
        self.assertEqual(len(manifests), 1)
        for m in manifests:
            self.assertIn('release', m)
            self.assertIn('hashes', m)
            self.assertEqual(len(m['release']), 64)
            expected = hashlib.sha256(json.dumps(m['hashes'], sort_keys=True).encode()).hexdigest()
            self.assertEqual(m['release'], expected)
            self.assertTrue(has_unit(m['hashes']))
            self.assertIn('runner.py', m['hashes'])

    def test_v38_predecessor_manifests_valid(self):
        schema_path = Path(__file__).resolve().parents[2] / 'schemas/runner-predecessor-v38.json'
        manifests = json.loads(schema_path.read_text())
        self.assertEqual(len(manifests), 7)
        self.assertEqual(len({m['release'] for m in manifests}), len(manifests))
        for manifest in manifests:
            hashes = manifest['hashes']
            self.assertEqual(
                manifest['release'],
                hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest(),
            )
            self.assertTrue(has_unit(hashes))
            self.assertIn('runner.py', hashes)

    def test_v39_predecessor_manifest_valid(self):
        path = Path(__file__).resolve().parents[2] / 'schemas/runner-predecessor-v39.json'
        manifest = json.loads(path.read_text())
        hashes = manifest['hashes']
        self.assertEqual(
            manifest['release'],
            hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest(),
        )
        self.assertTrue(has_unit(hashes))
        self.assertIn('runner.py', hashes)

    def test_v41_predecessor_manifest_valid(self):
        path = Path(__file__).resolve().parents[2] / 'schemas/runner-predecessor-v41.json'
        manifest = json.loads(path.read_text())
        hashes = manifest['hashes']
        self.assertEqual(
            manifest['release'],
            hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest(),
        )
        self.assertEqual(manifest['release'], 'e8001462579aeb8ee855095c967d950d2aab2a377d32bf1c6e232af294502dae')
        self.assertTrue(has_unit(hashes))
        self.assertIn('vless.py', hashes)

    def test_v42_predecessor_manifest_matches_released_bundle(self):
        path = Path(__file__).resolve().parents[2] / 'schemas/runner-predecessor-v42.json'
        manifest = json.loads(path.read_text())
        hashes = manifest['hashes']
        self.assertEqual(
            manifest['release'],
            hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest(),
        )
        self.assertEqual(manifest['release'], 'dc994f02b954447ceda7c7f3952acae816fc0a7b6eeb36ca93a8310f282658e7')
        self.assertTrue(has_unit(hashes))
        self.assertIn('vless.py', hashes)

    def test_protocol_remove_plan_action(self):
        with patch('runner.protocol_removal_plan', return_value={'test': 123}) as mock_plan:
            res = self.store.request(dict(version=1, action='protocol_remove_plan', protocol='vless'))
            self.assertEqual(res['code'], 'ok')
            self.assertEqual(res['removalPlan'], {'test': 123})
            mock_plan.assert_called_once_with('vless')



    def test_repeat_and_conflicting_request_identity(self):
        req = submit()
        first = self.store.request(req)
        self.store.tick()
        second = self.store.request(req)
        self.assertEqual(second['jobs'][0]['checkpoint'], 1)
        self.assertEqual(len(self.store.request(dict(version=1, action='list'))['jobs']), 1)
        self.assertEqual(self.store.request({**req, 'count': 4})['code'], 'conflict')
        self.assertGreater(second['jobs'][0]['sequence'], first['jobs'][0]['sequence'])

    def test_list_returns_only_the_last_event_of_each_job(self):
        self.store.request(submit(1, count=2))
        self.store.tick()
        self.store.tick()
        status = self.store.request(dict(version=1, action='status', id=submit(1)['id'], cursor=0))['jobs'][0]
        self.assertGreater(len(status['events']), 1)
        listed = self.store.request(dict(version=1, action='list'))['jobs']
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]['events'], status['events'][-1:])
        self.assertEqual(listed[0]['events'][0]['sequence'], listed[0]['sequence'])
        self.assertIn('timestamp', listed[0]['events'][0])

    def test_two_connections_admit_one_job(self):
        def request(number):
            store = Store(self.directory)
            try: return store.request(submit(number))['code']
            finally: store.close()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(request, [1,2])), ['busy', 'ok'])

    def test_job_status_list_and_cancel_do_not_wait_for_probe_lease(self):
        import connectivity_probe as probes
        self.store.request(submit())
        def request(value):
            store = Store(self.directory)
            try: return store.request(value)
            finally: store.close()
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            with probes.operation_lock(self.store):
                requests = [
                    dict(version=1, action='status', id=submit()['id'], cursor=0),
                    dict(version=1, action='list'),
                    dict(version=1, action='cancel', id=submit()['id']),
                ]
                results = [pool.submit(request, value) for value in requests]
                self.assertEqual([future.result(timeout=2)['code'] for future in results], ['ok'] * 3)
                blocked = pool.submit(request, submit(2))
                with self.assertRaises(concurrent.futures.TimeoutError):
                    blocked.result(timeout=0.1)
            self.assertEqual(blocked.result(timeout=2)['code'], 'busy')


    def test_reality_scan_waits_only_for_another_scan(self):
        import connectivity_probe as probes
        scan = dict(version=1, action='reality_scan', id='b' * 32, target='example.com:443', sni='example.com')
        def request(value):
            store = Store(self.directory)
            try: return store.request(value)
            finally: store.close()
        with patch('runner.panel_call', return_value=dict(tls13=True, h2=True)), \
                concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            # A probe lease or an Xray check holds the operation lock: a scan
            # no longer waits for it and answers probe_busy.
            with probes.operation_lock(self.store):
                answer = pool.submit(request, scan).result(timeout=2)
                self.assertEqual((answer['code'], answer['realityScan']), ('ok', dict(tls13=True, h2=True)))
            # A running scan holds every other RPC back no more.
            with probes.scan_lock(self.store):
                self.assertEqual(pool.submit(request, submit(5)).result(timeout=5)['code'], 'ok')
                waiting = pool.submit(request, scan)
                with self.assertRaises(concurrent.futures.TimeoutError):
                    waiting.result(timeout=0.2)
            self.assertEqual(waiting.result(timeout=2)['code'], 'ok')
            with probes.scan_lock(self.store), patch.object(probes.scan_lock, '__defaults__', (0.2,)):
                self.assertEqual(pool.submit(request, scan).result(timeout=2)['code'], 'probe_busy')

    def test_two_devices_retry_same_id_create_one_job_and_one_event(self):
        def request(_):
            store = Store(self.directory)
            try:
                return store.request(submit())['code']
            finally:
                store.close()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(list(pool.map(request, range(2))), ['ok', 'ok'])
        self.assertEqual(self.store.db.execute('SELECT COUNT(*) FROM jobs').fetchone()[0], 1)
        self.assertEqual(self.store.db.execute('SELECT COUNT(*) FROM events').fetchone()[0], 1)
        self.store.tick()
        second = Store(self.directory)
        try:
            observed = second.request(dict(version=1, action='status', id=submit()['id'], cursor=0))
            repeated = second.request(submit())
            self.assertEqual(observed['jobs'], repeated['jobs'])
            self.assertEqual(observed['jobs'][0]['checkpoint'], 1)
        finally:
            second.close()

    def test_cancel_and_replay_terminal(self):
        req = submit()
        self.store.request(req)
        cancel = dict(version=1, action='cancel', id=req['id'])
        self.store.request(cancel)
        self.store.request(cancel)
        self.store.tick()
        result = self.store.request(req)['jobs'][0]
        self.assertEqual(result['status'], 'cancelled')
        self.assertEqual(result['checkpoint'], 0)
        self.assertEqual([e['code'] for e in result['events']].count('cancel_requested'), 1)
        self.assertEqual(self.store.request(cancel)['jobs'][0]['sequence'], result['sequence'])

    def test_restart_resumes_checkpoint_and_events(self):
        req = submit()
        status = dict(version=1, action='status', id=req['id'], cursor=0)
        self.store.request(req)
        self.store.tick()
        before = self.store.request(status)['jobs'][0]
        self.assertEqual(before['checkpoint'], 1)
        self.store.close()
        self.store = Store(self.directory)
        self.store.recover()
        self.store.tick()
        self.store.tick()
        result = self.store.request(status)['jobs'][0]
        self.assertEqual(result['status'], 'succeeded')
        self.assertEqual(result['checkpoint'], 3)
        samples = [(e['progress'], e['total']) for e in result['events'] if e['code'] == 'sample']
        self.assertEqual(samples, [(1, 3), (2, 3), (3, 3)])
        sequences = [e['sequence'] for e in result['events']]
        self.assertEqual(sequences, list(range(1, result['sequence'] + 1)))
        resumed = self.store.request({**status, 'cursor': before['sequence']})['jobs'][0]
        self.assertEqual(resumed['sequence'], result['sequence'])
        self.assertEqual(
            [(e['code'], e['progress'], e['total']) for e in resumed['events']],
            [('recovered', 1, 3), ('sample', 2, 3), ('sample', 3, 3), ('succeeded', 3, 3)],
        )

    def test_checkpoint_can_report_different_progress(self):
        req = submit()
        before = self.store.request(req)['jobs'][0]
        with self.store.db:
            self.store.checkpoint(req['id'], 1, 'sample', req['count'], progress=0)
            self.assertTrue(self.store.db.in_transaction)

        status = dict(version=1, action='status', id=req['id'], cursor=before['sequence'])
        result = self.store.request(status)['jobs'][0]
        self.assertEqual(result['checkpoint'], 1)
        self.assertEqual(result['sequence'], before['sequence'] + 1)
        self.assertEqual(
            [(e['code'], e['progress'], e['total']) for e in result['events']],
            [('sample', 0, 3)],
        )

    def test_failed_event_write_rolls_back_checkpoint_and_resource(self):
        req = submit()
        status = dict(version=1, action='status', id=req['id'], cursor=0)
        self.store.request(req)
        self.store.tick()
        before = self.store.request(status)['jobs'][0]
        self.store.db.execute("CREATE TRIGGER fail_event BEFORE INSERT ON events "
                              "BEGIN SELECT RAISE(ABORT, 'fixture disk failure'); END")

        with self.assertRaisesRegex(sqlite3.IntegrityError, 'fixture disk failure'), self.store.db:
            self.store.db.execute('INSERT INTO vless_resources VALUES (?,?)', ('fixture', '{}'))
            self.store.checkpoint(req['id'], 2, 'sample', req['count'])

        self.assertEqual(self.store.request(status)['jobs'][0], before)
        self.assertIsNone(self.store.db.execute('SELECT id FROM vless_resources').fetchone())

    def test_failed_event_write_rolls_back_submission(self):
        self.store.db.execute("CREATE TRIGGER fail_event BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'fixture disk failure'); END")
        with self.assertRaises(sqlite3.Error): self.store.request(submit())
        self.assertEqual(self.store.db.execute('SELECT COUNT(*) FROM jobs').fetchone()[0], 0)
        self.store.db.execute('DROP TRIGGER fail_event')
        self.assertEqual(self.store.request(submit())['code'], 'ok')

    def test_checkpoint_and_event_are_atomic_on_disk_error(self):
        req = submit()
        self.store.request(req); self.store.tick()
        previous = self.store.request(req)['jobs'][0]
        self.store.db.execute("CREATE TRIGGER fail_event BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'fixture'); END")
        with self.assertRaises(sqlite3.Error): self.store.tick()
        self.store.db.execute('DROP TRIGGER fail_event')
        current = self.store.request(req)['jobs'][0]
        self.assertEqual(current, previous)

    def test_event_cursor_and_rotation(self):
        req = submit()
        self.store.request(req)
        with self.store.db:
            for _ in range(SCHEMA['maxEvents'] + 10): self.store.event(req['id'], 'recovered', 0, req['count'])
        job = self.store.request(dict(version=1, action='status', id=req['id'], cursor=0))['jobs'][0]
        self.assertEqual(len(job['events']), SCHEMA['maxEvents'])
        self.assertGreater(job['events'][0]['sequence'], 1)
        self.assertEqual(self.store.request(dict(version=1, action='status', id=req['id'], cursor=job['sequence']))['jobs'][0]['events'], [])

    def test_missing_requests_do_not_create_jobs(self):
        for action in ['status', 'cancel']:
            req = dict(version=1, action=action, id=submit()['id'])
            if action == 'status': req['cursor'] = 0
            self.assertEqual(self.store.request(req)['code'], 'missing')
        self.assertEqual(self.store.db.execute('SELECT COUNT(*) FROM jobs').fetchone()[0], 0)

    def test_probe_failure_is_terminal_with_saved_result(self):
        req = submit()
        self.store.request(req)
        with patch('runner.os.statvfs', side_effect=OSError()): self.store.tick()
        self.assertEqual(self.store.request(req)['jobs'][0]['status'], 'failed')

    def test_future_database_schema_is_not_downgraded(self):
        self.store.db.execute('PRAGMA user_version=2')
        with self.assertRaises(ValueError): Store(self.directory)
        self.assertEqual(self.store.db.execute('PRAGMA user_version').fetchone()[0], 2)

    def test_clear_managed_clients(self):
        res = self.store.request(dict(version=1, action='clear_managed_clients'))
        self.assertEqual(res['code'], 'ok')
        self.assertEqual(res['clearedClients'], {'cleared': 0})
        # Add sample resources and revoked clients
        with self.store.db:
            self.store.db.execute('INSERT INTO revoked_clients VALUES (?, ?)', ('ws1', 'u1'))
            self.store.db.execute('INSERT INTO tt_resources VALUES (?, ?)', ('res1', json.dumps({
                'workspaceId': 'ws1', 'spec': {'id': 'res1'}, 'clients': [{'id': 'u1', 'username': 'user1'}]
            })))
            self.store.db.execute('INSERT INTO awg_resources VALUES (?, ?)', ('res2', json.dumps({
                'workspaceId': 'ws1', 'spec': {'id': 'res2'}, 'clients': [{'id': 'u1', 'publicKey': 'our_key_b64'}]
            })))
        res = self.store.request(dict(version=1, action='clear_managed_clients'))
        self.assertEqual(res['code'], 'ok')
        self.assertEqual(res['clearedClients'], {'cleared': 0})
        # Verify TunHub revoked clients are NOT wiped
        self.assertEqual(self.store.db.execute('SELECT COUNT(*) FROM revoked_clients').fetchone()[0], 1)
        # Verify TunHub clients in resources are preserved
        row = self.store.db.execute('SELECT data FROM tt_resources WHERE id=?', ('res1',)).fetchone()[0]
        self.assertEqual(json.loads(row)['clients'], [{'id': 'u1', 'username': 'user1'}])

    def test_unconditional_queue_cancellation_when_daemon_is_dead(self):
        job_id = 'c' * 32
        apt_req = dict(version=1, action='submit', id=job_id, kind='apt_update', count=2, interval=1)
        encoded = json.dumps(apt_req, sort_keys=True, separators=(',', ':'))
        with self.store.db:
            # Emulate planned job in queue
            self.store.db.execute('INSERT INTO jobs VALUES (?,?,?,0,0,0,?)', (job_id, encoded, 'planned', time.time() - 70))
            self.store.event(job_id, 'planned', 0, 2)
            # Emulate stopped daemon (heartbeat older than 60 seconds)
            self.store.db.execute('INSERT OR REPLACE INTO health VALUES (1, ?)', (time.time() - 65,))

        # Verify initial planned status
        self.assertEqual(self.store.db.execute('SELECT status FROM jobs WHERE id=?', (job_id,)).fetchone()[0], 'planned')

        # Send cancel request
        res = self.store.request(dict(version=1, action='cancel', id=job_id))
        self.assertEqual(res['code'], 'ok')
        job = res['jobs'][0]

        # Verify immediate synchronous transition to cancelled
        self.assertEqual(job['status'], 'cancelled')
        self.assertEqual(job['cancelRequested'], True)

        # Verify cancelled event is written to events table
        events = [json.loads(r[0])['code'] for r in self.store.db.execute('SELECT event FROM events WHERE id=? ORDER BY sequence', (job_id,)).fetchall()]
        self.assertIn('cancelled', events)

        # Verify queue is clear and no busy locks remain for installer
        busy_row = self.store.db.execute("SELECT 1 FROM jobs WHERE status IN ('planned','running') AND cancel=0").fetchone()
        self.assertIsNone(busy_row)

    def test_panel_update_plan_handles_panel_error_and_exceptions(self):
        from panel import PanelError
        req = {'version': 1, 'action': 'panel_update_plan', 'id': 'e' * 32}

        # 1. PanelError returns error.code
        with patch('runner.panel_update_plan', side_effect=PanelError('panel_conflict')):
            res = self.store.request(req)
            self.assertEqual(res['code'], 'panel_conflict')

        # 2. General Exception returns 'failed'
        with patch('runner.panel_update_plan', side_effect=RuntimeError('unexpected crash')):
            res = self.store.request(req)
            self.assertEqual(res['code'], 'failed')

    def test_cleanup_job_transients_removes_apt_started_marker(self):
        from runner import cleanup_job_transients
        job_id = '8' * 32
        marker = self.directory / f'apt-{job_id}.started'
        marker.write_text('started')
        self.assertTrue(marker.exists())

        cleanup_job_transients(self.directory, job_id)
        self.assertFalse(marker.exists())

    def test_cleanup_removes_secret_bearing_edit_and_egress_files(self):
        from runner import cleanup_job_transients
        job_id = '7' * 32
        names = [f'awg-external-{job_id}.json', f'tt-external-{job_id}.json', f'client-egress-{job_id}.json',
                 f'tt-certificate-{job_id}.json', f'recover-{job_id}.json']
        kept = [f'egress-access-{job_id}.json', f'adopt-{job_id}-' + 'b' * 32 + '.json', 'awg-external-' + '6' * 32 + '.json']
        for name in names + kept:
            (self.directory / name).write_text('secret')
        cleanup_job_transients(self.directory, job_id)
        self.assertEqual(sorted(p.name for p in self.directory.glob('*.json')), sorted(kept))

    def test_adoption_intents_are_pruned_only_when_unreferenced_and_settled(self):
        from runner import prune_adoption_intents
        def job(number, status):
            req = dict(version=1, action='submit', id=f'{number:032x}', kind='awg_apply', count=3, interval=1)
            with self.store.db:
                self.store.db.execute('INSERT INTO jobs VALUES (?,?,?,0,0,0,?)', (req['id'], json.dumps(req), status, time.time()))
            return req['id']
        current, older, failed = job(1, 'succeeded'), job(2, 'succeeded'), job(3, 'failed')
        with self.store.db:
            self.store.db.execute('INSERT INTO awg_resources VALUES (?,?)', ('b' * 32, json.dumps(dict(jobId=current))))
        files = {name: self.directory / ('adopt-%s-%s.%s' % (name, 'b' * 32, suffix))
                 for name, suffix in ((current, 'json'), (older, 'json'), (failed, 'json'), ('9' * 32, 'restart'))}
        for path in files.values():
            path.write_text('{}')
        prune_adoption_intents(self.store)
        self.assertTrue(files[current].exists())  # Read back by the record.
        self.assertTrue(files[failed].exists())   # Needed by resume.
        self.assertFalse(files[older].exists())
        self.assertFalse(files['9' * 32].exists())  # Its job row is long gone.


class RunnerCoreTests(unittest.TestCase):
    """Idle cost, liveness, retention and crash parking of the job core."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        self.store = Store(self.directory)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def _job(self, number, status='succeeded', checkpoint=0, created=None, kind='diagnostic', cancel=0):
        req = submit(number) if kind == 'diagnostic' else dict(
            version=1, action='submit', id=f'{number:032x}', kind=kind, count=2, interval=1)
        encoded = json.dumps(req, sort_keys=True, separators=(',', ':'))
        with self.store.db:
            self.store.db.execute('INSERT INTO jobs VALUES (?,?,?,?,0,?,?)', (
                req['id'], encoded, status, checkpoint, cancel, time.time() if created is None else created))
            self.store.event(req['id'], 'planned', 0, req['count'])
        return req['id']

    def test_idle_tick_writes_nothing(self):
        before = self.store.db.total_changes
        for _ in range(5):
            self.assertEqual(self.store.tick(), 0.25)
        self.assertEqual(self.store.db.total_changes, before)

    def test_reopening_a_current_database_does_not_write(self):
        again = Store(self.directory)
        try:
            self.assertEqual(again.db.total_changes, 0)
        finally:
            again.close()

    def test_tables_added_by_later_releases_are_created(self):
        with self.store.db:
            self.store.db.execute('DROP TABLE step_crashes')
        Store(self.directory).close()
        names = {r[0] for r in self.store.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn('step_crashes', names)

    def test_runner_import_keeps_protocol_modules_unloaded(self):
        import subprocess
        source = Path(__file__).resolve().parents[2] / 'server/runner'
        probe = ('import sys; sys.path.insert(0, %r); import runner; '
                 'print(",".join(m for m in ("panel", "vless", "component_upgrade", "ssl") if m in sys.modules))') % str(source)
        result = subprocess.run([sys.executable, '-I', '-c', probe], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), '')

    def test_worker_lock_is_detected_without_taking_it(self):
        import fcntl
        from runner import worker_running
        self.assertFalse(worker_running(self.directory))
        with (self.directory / 'worker.lock').open('a') as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertTrue(worker_running(self.directory))
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
        self.assertFalse(worker_running(self.directory))

    def test_worker_lock_ignores_same_inode_on_other_device(self):
        from io import StringIO
        from runner import worker_running
        lock_file = self.directory / 'worker.lock'
        lock_file.write_text('')
        st = os.stat(str(lock_file))
        major, minor = os.major(st.st_dev), os.minor(st.st_dev)
        proc_locks = (
            f'1: FLOCK  ADVISORY  WRITE 1234 {major ^ 1:02x}:{minor:02x}:{st.st_ino} 0 EOF\n'
            f'2: FLOCK  ADVISORY  WRITE 1235 {major:02x}:{minor ^ 1:02x}:{st.st_ino} 0 EOF\n'
            f'3: FLOCK  ADVISORY  WRITE 1236 zz:yy:{st.st_ino} 0 EOF\n'
        )
        with patch('runner.open', create=True, return_value=StringIO(proc_locks)):
            self.assertFalse(worker_running(self.directory))

    def test_worker_lock_matches_major_minor_and_inode(self):
        from io import StringIO
        from runner import worker_running
        lock_file = self.directory / 'worker.lock'
        lock_file.write_text('')
        st = os.stat(str(lock_file))
        major, minor = os.major(st.st_dev), os.minor(st.st_dev)
        proc_locks = (
            f'1: FLOCK  ADVISORY  WRITE 1234 {major ^ 1:02x}:{minor:02x}:{st.st_ino} 0 EOF\n'
            f'2: FLOCK  ADVISORY  WRITE 5678 {major:02x}:{minor:02x}:{st.st_ino} 0 EOF\n'
        )
        with patch('runner.open', create=True, return_value=StringIO(proc_locks)):
            self.assertTrue(worker_running(self.directory))

    def _stale(self):
        with self.store.db:
            self.store.db.execute('INSERT OR REPLACE INTO health VALUES (1, ?)', (time.time() - 600,))

    def test_running_worker_keeps_its_jobs_despite_a_stale_heartbeat(self):
        job_id = self._job(1, status='running', checkpoint=1, created=time.time() - 600, kind='apt_update')
        self._stale()
        with patch('runner.worker_running', return_value=True):
            self.store.request(dict(version=1, action='list'))
        self.assertEqual(self.store.db.execute('SELECT status FROM jobs WHERE id=?', (job_id,)).fetchone()[0], 'running')

    def test_no_reaping_right_after_boot(self):
        job_id = self._job(1, status='running', created=time.time() - 600, kind='apt_update')
        self._stale()
        with patch('runner.worker_running', return_value=False), patch('runner.BOOT_GRACE', 120), \
             patch('runner.Path.read_text', return_value='30.0 10.0'):
            self.assertFalse(self.store.daemon_stopped())
        self.assertEqual(self.store.db.execute('SELECT status FROM jobs WHERE id=?', (job_id,)).fetchone()[0], 'running')

    def test_reaped_job_with_applied_steps_is_partially_applied(self):
        applied = self._job(1, status='running', checkpoint=1, created=time.time() - 600, kind='apt_update')
        untouched = self._job(2, status='planned', checkpoint=0, created=time.time() - 600, kind='apt_update')
        self._stale()
        with patch('runner.worker_running', return_value=False):
            self.store.request(dict(version=1, action='list'))
        status = lambda i: self.store.db.execute('SELECT status FROM jobs WHERE id=?', (i,)).fetchone()[0]
        self.assertEqual(status(applied), 'partially_applied')
        self.assertEqual(status(untouched), 'failed')

    def test_cancel_of_a_stopped_worker_job_reports_applied_steps(self):
        job_id = self._job(1, status='running', checkpoint=1, kind='apt_update')
        self._stale()
        with patch('runner.worker_running', return_value=False):
            res = self.store.request(dict(version=1, action='cancel', id=job_id))
        self.assertEqual(res['jobs'][0]['status'], 'partially_applied')

    def test_full_history_is_pruned_instead_of_refusing_jobs(self):
        old = time.time() - 40 * 86400
        with self.store.db:
            for n in range(SCHEMA['maxJobs']):
                req = submit(n + 10)
                self.store.db.execute('INSERT INTO jobs VALUES (?,?,?,1,0,0,?)', (
                    req['id'], json.dumps(req, sort_keys=True, separators=(',', ':')), 'succeeded', old + n))
        res = self.store.request(submit(5))
        self.assertEqual(res['code'], 'ok')
        count = self.store.db.execute('SELECT COUNT(*) FROM jobs').fetchone()[0]
        self.assertLessEqual(count, SCHEMA['maxJobs'] - SCHEMA['pageSize'] + 1)

    def test_pruning_keeps_ownership_records_and_resource_jobs(self):
        old = time.time() - 40 * 86400
        panel = self._job(1, kind='panel_install', created=old)
        referenced = self._job(2, created=old)
        recent = self._job(3)
        with self.store.db:
            self.store.db.execute('INSERT INTO vless_resources VALUES (?,?)', ('r', json.dumps(dict(jobId=referenced))))
            for n in range(SCHEMA['maxJobs']):
                req = submit(n + 10)
                self.store.db.execute('INSERT INTO jobs VALUES (?,?,?,1,0,0,?)', (
                    req['id'], json.dumps(req, sort_keys=True, separators=(',', ':')), 'failed', old + n))
        self.assertTrue(self.store.prune_jobs())
        left = {r[0] for r in self.store.db.execute('SELECT id FROM jobs')}
        self.assertTrue({panel, referenced, recent} <= left)

    def test_a_step_that_keeps_crashing_is_parked(self):
        job_id = self._job(1, status='running', checkpoint=1, kind='apt_update')
        from runner import MAX_STEP_CRASHES
        attempts = [self.store.record_crash(job_id, 1) for _ in range(MAX_STEP_CRASHES)]
        self.assertEqual(attempts, list(range(1, MAX_STEP_CRASHES + 1)))
        self.assertEqual(self.store.record_crash(job_id, 2), 1)  # Progress resets the count.
        self.store.park(job_id)
        self.assertEqual(self.store.db.execute('SELECT status FROM jobs WHERE id=?', (job_id,)).fetchone()[0], 'needs_attention')
        self.assertIsNone(self.store.db.execute('SELECT 1 FROM step_crashes WHERE id=?', (job_id,)).fetchone())

    def test_clear_managed_clients_waits_for_running_jobs(self):
        self._job(1, status='running', kind='apt_update')
        res = self.store.request(dict(version=1, action='clear_managed_clients'))
        self.assertEqual(res['code'], 'busy')

    def test_clear_managed_clients_reports_an_unreachable_panel(self):
        with self.store.db:
            self.store.db.execute('INSERT INTO vless_resources VALUES (?,?)', ('r', json.dumps(dict(panelId='p' * 32))))
        with patch('runner.panel_for', side_effect=OSError()):
            res = self.store.request(dict(version=1, action='clear_managed_clients'))
        self.assertEqual(res['code'], 'clear_managed_clients_failed')

    def test_startup_sweep_removes_finished_panel_update_backups(self):
        from runner import slim_finished_jobs
        done = self._job(1, kind='panel_update')
        failed = self._job(2, status='failed', kind='panel_update')
        for job_id in (done, failed):
            work = self.directory / ('panel-update-' + job_id) / 'backup'
            work.mkdir(parents=True)
            (work / 'x-ui.db').write_bytes(b'db')
            (work.parent / 'snapshot.json').write_text('{}')
        slim_finished_jobs(self.store)
        self.assertFalse((self.directory / ('panel-update-' + done)).exists())
        # A failed update may be resumed from its backup.
        self.assertTrue((self.directory / ('panel-update-' + failed) / 'backup' / 'x-ui.db').exists())

    def test_failed_cancel_rollback_keeps_the_backup(self):
        job_id = self._job(1, status='running', checkpoint=0, kind='vless_apply', cancel=1)
        backup = self.directory / ('vless-backup-' + job_id + '.json')
        backup.write_text('{}')
        class Task:
            def rollback(self):
                raise OSError()
        with patch('runner.validate_request', side_effect=lambda r: r), patch('runner.VlessApply', return_value=Task()):
            self.store.tick()
        self.assertEqual(self.store.db.execute('SELECT status FROM jobs WHERE id=?', (job_id,)).fetchone()[0], 'needs_attention')
        self.assertTrue(backup.exists())

    def test_early_cancel_rollback_keeps_its_backup_until_restored(self):
        import awg, tt, vless
        workspace = 'f' * 32
        def task(cls, prefix, attr, number):
            value = cls.__new__(cls)
            value.store, value.req = self.store, dict(id=('%x' % number) * 32)
            setattr(value, attr, dict(workspaceId=workspace, resources=[]))
            return value, self.directory / (prefix + '-backup-' + value.req['id'] + '.json')
        cases = [(awg.AwgApply, 'awg', 'payload', 'resources', 'awg_resources'),
                 (tt.TtApply, 'tt', 'p', 'records', 'tt_resources'),
                 (vless.VlessApply, 'vless', 'payload', 'resources', 'vless_resources')]
        for number, (cls, prefix, attr, key, table) in enumerate(cases, 1):
            with self.subTest(kind=prefix):
                value, backup = task(cls, prefix, attr, number)
                value.rollback()  # No backup: nothing was prepared.
                # Too large: nothing is restored, the copy stays for a person.
                with open(backup, 'wb') as file: file.truncate(16777217)
                os.chmod(backup, 0o600)
                with self.assertRaises(Exception): value.rollback()
                self.assertTrue(backup.exists())
                # A restore that fails midway keeps it too.
                backup.write_text(json.dumps({key: []}))
                with self.assertRaises(Exception): value.rollback()
                self.assertTrue(backup.exists())
                # A repeated rollback restores and only then removes it.
                record = dict(workspaceId=workspace, id='e' * 32)
                backup.write_text(json.dumps({key: {'e' * 32: record}}))
                value.rollback()
                self.assertFalse(backup.exists())
                row = self.store.db.execute('SELECT data FROM ' + table + ' WHERE id=?', ('e' * 32,)).fetchone()
                self.assertEqual(json.loads(row[0])['workspaceId'], workspace)

    def test_standalone_entry_points_import_under_isolated_python(self):
        # systemd starts these files directly with python3 -I, which keeps the
        # script directory off sys.path. Without arguments each one must stop
        # at its own usage check, never on an import of a sibling module.
        import subprocess
        source = Path(__file__).resolve().parents[2] / 'server/runner'
        for name in ('apt', 'awg_network', 'connectivity_probe', 'ssh_harden', 'server_reboot',
                     'tt_certificates', 'xray_transaction', 'component_upgrade'):
            with self.subTest(module=name):
                result = subprocess.run([sys.executable, '-I', str(source / (name + '.py'))], capture_output=True,
                                        stdin=subprocess.DEVNULL, timeout=60, cwd=tempfile.gettempdir())
                self.assertNotIn(b'ModuleNotFoundError', result.stderr)
                self.assertNotIn(b'ImportError', result.stderr)

    def test_concurrent_atomic_writes_do_not_collide(self):
        from panel import atomic_file
        target = self.directory / 'record.json'
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            list(pool.map(lambda n: atomic_file(target, json.dumps(dict(n=n)).encode()), range(64)))
        self.assertIn('n', json.loads(target.read_text()))
        self.assertEqual([p.name for p in self.directory.iterdir() if p.name.endswith('.tunhub-tmp')], [])

    def test_atomic_copy_replaces_with_mode_and_owner_and_failure_keeps_target(self):
        from panel import atomic_copy
        source, target = self.directory / 'source.bin', self.directory / 'target.bin'
        source.write_bytes(b'x' * 3000000)
        target.write_bytes(b'old')
        atomic_copy(source, target, 0o755, (os.getuid(), os.getgid()))
        self.assertEqual(target.read_bytes(), source.read_bytes())
        self.assertEqual(target.stat().st_mode & 0o777, 0o755)
        self.assertEqual(target.stat().st_uid, os.getuid())
        with self.assertRaises(FileNotFoundError):
            atomic_copy(self.directory / 'missing.bin', target)
        self.assertEqual(target.read_bytes(), source.read_bytes())
        self.assertEqual([p.name for p in self.directory.iterdir() if p.name.endswith('.tunhub-tmp')], [])

    def test_heartbeat_loop_survives_temporary_sqlite_error(self):
        import io
        import signal
        import threading
        import runner
        import component_upgrade
        import ssh_guard
        import tls_search
        import traffic

        self.store.close()
        calls = []
        recovered = threading.Event()
        handlers = {}
        real_heartbeat = Store.heartbeat
        real_close = Store.close
        closes = []

        def fake_heartbeat(store_self):
            calls.append(time.time())
            if len(calls) == 2:
                raise sqlite3.OperationalError('database is locked')
            real_heartbeat(store_self)
            if len(calls) >= 3:
                recovered.set()

        def fake_close(store_self):
            closes.append(store_self)
            real_close(store_self)

        def fake_signal(sig, handler):
            handlers[sig] = handler

        def fake_tick(_store_self):
            if recovered.wait(timeout=2):
                handlers[signal.SIGTERM](signal.SIGTERM, None)
            else:
                handlers[signal.SIGTERM](signal.SIGTERM, None)
            return 0.01

        stderr = io.StringIO()
        with patch.object(runner, 'HEARTBEAT_INTERVAL', 0.01), \
             patch.object(Store, 'heartbeat', fake_heartbeat), \
             patch.object(Store, 'close', fake_close), \
             patch.object(Store, 'tick', fake_tick), \
             patch.object(runner, 'sweep_disk', lambda _s: None), \
             patch.object(runner, 'sweep_front', lambda: None), \
             patch.object(component_upgrade, 'recover_deadmen', lambda _s: None), \
             patch.object(tls_search, 'serve', lambda stop: stop.wait()), \
             patch.object(traffic, 'safe_migrate', lambda _s: None), \
             patch.object(traffic, 'safe_sample', lambda _s: None), \
             patch.object(ssh_guard, 'maintain', lambda _s: None), \
             patch.object(signal, 'signal', fake_signal), \
             patch.object(sys, 'stderr', stderr):
            runner.daemon(self.directory)

        self.assertTrue(recovered.is_set())
        self.assertGreaterEqual(len(calls), 3)
        self.assertEqual(len(closes), 2)
        self.assertIn('[runner] heartbeat skipped: OperationalError', stderr.getvalue())
        self.store = Store(self.directory)
        row = self.store.db.execute('SELECT heartbeat FROM health WHERE id=1').fetchone()
        self.assertIsNotNone(row)
        self.assertGreaterEqual(row[0], calls[2] - 0.1)

    def test_front_apply_jobs_defer_to_guard_apt_unless_cancelled(self):
        class Task:
            def rollback(self):
                pass

        for number, kind in enumerate(('vless_apply', 'tt_apply'), start=1):
            with self.subTest(kind=kind):
                job_id = self._job(number, status='planned', checkpoint=0, kind=kind, cancel=0)
                with patch('runner.guard_apt_running', return_value=True), \
                     patch('runner.validate_request', side_effect=lambda r: r), \
                     patch('runner.VlessApply', return_value=Task()) as vless_cls, \
                     patch('runner.TtApply', return_value=Task()) as tt_cls:
                    self.assertEqual(self.store.tick(), 1)
                vless_cls.assert_not_called()
                tt_cls.assert_not_called()
                self.assertEqual(
                    self.store.db.execute('SELECT status FROM jobs WHERE id=?', (job_id,)).fetchone()[0],
                    'planned',
                )
                with self.store.db:
                    self.store.db.execute('UPDATE jobs SET cancel=1 WHERE id=?', (job_id,))
                with patch('runner.guard_apt_running', return_value=True), \
                     patch('runner.validate_request', side_effect=lambda r: r), \
                     patch('runner.VlessApply', return_value=Task()), \
                     patch('runner.TtApply', return_value=Task()), \
                     patch('traffic.safe_sample'):
                    self.assertEqual(self.store.tick(), 0.1)
                self.assertEqual(
                    self.store.db.execute('SELECT status FROM jobs WHERE id=?', (job_id,)).fetchone()[0],
                    'cancelled',
                )

    def test_secret_fields_are_staged_not_stored_in_sqlite_and_unlinked_on_terminal(self):
        cases = (
            ('ssh_harden', '1' * 32, 7,
             dict(username='alice', port=2222, sudoPassword='SuperSecretSudoPassword!123'),
             'SuperSecretSudoPassword!123'),
            ('egress_apply', '2' * 32, 3,
             dict(panelId='a' * 32, enabled=True, uri='vless://11111111-1111-4111-8111-111111111111@exit.example:443#exit',
                  socksPort=0, observedHash='0' * 64),
             'vless://11111111-1111-4111-8111-111111111111@exit.example:443#exit'),
            ('tt_certificate', '3' * 32, 4,
             dict(id='c' * 32, domain='vpn.example', mode='import', listen='0.0.0.0', expectedIps=[], email='',
                  certificate='', privateKey='', certificatePem='CERT-DATA',
                  privateKeyPem='-----BEGIN PRIVATE KEY-----\nSECRETKEYDATA\n-----END PRIVATE KEY-----\n'),
             'SECRETKEYDATA'),
        )
        for kind, job_id, count, payload, secret in cases:
            with self.subTest(kind=kind):
                req = dict(version=1, action='submit', id=job_id, kind=kind, count=count, interval=1,
                           payload=json.dumps(payload), fingerprint='f' * 64)
                res = self.store.request(req)
                self.assertEqual(res['code'], 'ok', res)
                stored = self.store.db.execute('SELECT request FROM jobs WHERE id=?', (job_id,)).fetchone()[0]
                self.assertNotIn(secret, stored)
                staged = self.directory / ('job-secret-' + job_id + '.json')
                self.assertTrue(staged.is_file())
                self.assertEqual(staged.stat().st_mode & 0o777, 0o600)
                # Idempotent replay matches; different secret conflicts.
                self.assertEqual(self.store.request(req)['code'], 'ok')
                altered = dict(payload)
                for key in ('sudoPassword', 'uri', 'privateKeyPem'):
                    if key in altered:
                        altered[key] = altered[key] + '-other'
                self.assertEqual(self.store.request({**req, 'payload': json.dumps(altered)})['code'], 'conflict')
                # Terminal transition unlinks the staged secret file.
                self.store.finish(job_id, 'succeeded', 'succeeded', count)
                self.assertFalse(staged.exists())
                # Post-terminal idempotent replay still succeeds without recreating the secret file.
                self.assertEqual(self.store.request(req)['code'], 'ok')
                self.assertFalse(staged.exists())

    def test_store_open_scrubs_historical_plaintext_secrets_without_writing_clean_db(self):
        historical = (
            ('4' * 32, 'ssh_harden', 7, 'succeeded',
             dict(username='alice', port=2222, sudoPassword='LegacySudoPassword!')),
            ('5' * 32, 'egress_apply', 3, 'succeeded',
             dict(panelId='a' * 32, enabled=True, uri='vless://legacy-uuid@exit.example:443#legacy',
                  socksPort=0, observedHash='0' * 64)),
            ('6' * 32, 'tt_certificate', 4, 'failed',
             dict(id='c' * 32, domain='vpn.example', mode='import', listen='0.0.0.0', expectedIps=[], email='',
                  certificate='', privateKey='', certificatePem='CERT', privateKeyPem='LEGACY-PRIVATE-KEY')),
        )
        with self.store.db:
            for job_id, kind, count, status, payload in historical:
                raw = dict(version=1, action='submit', id=job_id, kind=kind, count=count, interval=1,
                           payload=json.dumps(payload), fingerprint='e' * 64)
                self.store.db.execute('INSERT INTO jobs VALUES (?,?,?,0,0,0,?)',
                                      (job_id, json.dumps(raw, sort_keys=True, separators=(',', ':')), status, time.time()))
        self.store.close()
        reopened = Store(self.directory)
        try:
            for job_id, _kind, _count, _status, _payload in historical:
                stored = reopened.db.execute('SELECT request FROM jobs WHERE id=?', (job_id,)).fetchone()[0]
                for secret in ('LegacySudoPassword!', 'vless://legacy-uuid@exit.example:443#legacy', 'LEGACY-PRIVATE-KEY'):
                    self.assertNotIn(secret, stored)
        finally:
            reopened.close()
        clean = Store(self.directory)
        try:
            self.assertEqual(clean.db.total_changes, 0)
        finally:
            clean.close()
        self.store = Store(self.directory)

    def test_staged_secrets_are_delivered_to_tasks_and_unlinked_on_terminal(self):
        from runner import sweep_secret_payloads

        # 1. tt_certificate (mode=import): task receives real privateKeyPem; failure unlinks secret and sets resumable=False.
        cert_id = '7' * 32
        cert_payload = dict(
            id='c' * 32, domain='vpn.example', mode='import', listen='0.0.0.0', expectedIps=[], email='',
            certificate='', privateKey='', certificatePem='CERT-PEM',
            privateKeyPem='-----BEGIN PRIVATE KEY-----\nTOPSECRET\n-----END PRIVATE KEY-----\n',
        )
        cert_req = dict(version=1, action='submit', id=cert_id, kind='tt_certificate', count=4, interval=1,
                        payload=json.dumps(cert_payload), fingerprint='a' * 64)
        self.assertEqual(self.store.request(cert_req)['code'], 'ok')
        seen_cert = {}

        class FakeCertJob:
            def __init__(self, store, req):
                seen_cert['payload'] = json.loads(req['payload'])

            def step(self, number):
                raise ValueError('boom')

        with patch('runner.CertificateJob', FakeCertJob), \
             patch('runner.guard_apt_running', return_value=False), \
             patch('traffic.safe_sample'):
            self.store.tick()
        self.assertEqual(seen_cert['payload']['privateKeyPem'], cert_payload['privateKeyPem'])
        self.assertNotIn('_secretSha256', seen_cert['payload'])
        self.assertFalse((self.directory / ('job-secret-' + cert_id + '.json')).exists())
        status = self.store.request(dict(version=1, action='status', id=cert_id, cursor=0))['jobs'][0]
        self.assertEqual(status['status'], 'failed')
        self.assertFalse(status['resumable'])

        # 2. tt_certificate (mode=acme, no privateKeyPem): no secret file created and failed job stays resumable.
        acme_id = '8' * 32
        acme_payload = dict(
            id='c' * 32, domain='vpn.example', mode='acme', listen='0.0.0.0', expectedIps=[], email='',
            certificate='', privateKey='', certificatePem='', privateKeyPem='',
        )
        acme_req = dict(version=1, action='submit', id=acme_id, kind='tt_certificate', count=4, interval=1,
                        payload=json.dumps(acme_payload), fingerprint='a' * 64)
        self.assertEqual(self.store.request(acme_req)['code'], 'ok')
        self.assertFalse((self.directory / ('job-secret-' + acme_id + '.json')).exists())
        self.store.finish(acme_id, 'failed', 'failed', 4)
        self.assertTrue(self.store.request(dict(version=1, action='status', id=acme_id, cursor=0))['jobs'][0]['resumable'])

        # 3. egress_apply: task receives real uri across ticks; terminal status unlinks staged secret file.
        egress_id = '9' * 32
        egress_payload = dict(
            panelId='a' * 32, enabled=True, uri='vless://22222222-2222-4222-8222-222222222222@exit.example:443#e',
            socksPort=0, observedHash='0' * 64,
        )
        egress_req = dict(version=1, action='submit', id=egress_id, kind='egress_apply', count=3, interval=1,
                          payload=json.dumps(egress_payload), fingerprint='b' * 64)
        self.assertEqual(self.store.request(egress_req)['code'], 'ok')
        seen_egress = []

        class FakeEgress:
            def __init__(self, store, req):
                seen_egress.append(json.loads(req['payload']))
                self.store, self.job_id = store, req['id']
                self.path = store.directory / ('client-egress-' + req['id'] + '.json')

            def step(self, number):
                with self.store.db:
                    self.store.checkpoint(self.job_id, number + 1, 'sample', 3)

        with patch('client_egress.EgressApply', FakeEgress), patch('traffic.safe_sample'):
            self.store.tick()
            self.assertTrue((self.directory / ('job-secret-' + egress_id + '.json')).exists())
            self.store.tick()
            self.store.tick()
        self.assertEqual(len(seen_egress), 3)
        self.assertEqual(seen_egress[-1]['uri'], egress_payload['uri'])
        self.assertNotIn('_secretSha256', seen_egress[-1])
        self.assertFalse((self.directory / ('job-secret-' + egress_id + '.json')).exists())

        # 4. ssh_harden: task receives real sudoPassword; sweep_secret_payloads removes orphan secret files.
        ssh_id = 'a' * 32
        ssh_payload = dict(username='alice', port=2222, sudoPassword='RealSudoPassword!9')
        ssh_req = dict(version=1, action='submit', id=ssh_id, kind='ssh_harden', count=7, interval=1,
                       payload=json.dumps(ssh_payload), fingerprint='c' * 64)
        self.assertEqual(self.store.request(ssh_req)['code'], 'ok')
        seen_ssh = {}

        class FakeSshHarden:
            def __init__(self, store, req):
                seen_ssh['payload'] = json.loads(req['payload'])
                self.store, self.job_id = store, req['id']

            def tick(self):
                self.store.finish(self.job_id, 'succeeded', 'ssh_harden_confirmed', 7)

        with patch('runner.SshHardenJob', FakeSshHarden), patch('traffic.safe_sample'):
            self.store.tick()
        self.assertEqual(seen_ssh['payload']['sudoPassword'], 'RealSudoPassword!9')
        self.assertNotIn('_secretSha256', seen_ssh['payload'])
        self.assertFalse((self.directory / ('job-secret-' + ssh_id + '.json')).exists())

        orphan = self.directory / ('job-secret-' + ('f' * 32) + '.json')
        orphan.write_text('{"payload":"stale"}')
        sweep_secret_payloads(self.store)
        self.assertFalse(orphan.exists())


if __name__ == '__main__':
    unittest.main()

