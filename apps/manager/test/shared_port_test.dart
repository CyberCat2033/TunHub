import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tunhub/l10n/app_localizations.dart';
import 'package:tunhub/network/network_controller.dart';
import 'package:tunhub/network/sample_inventory_reader.dart';
import 'package:tunhub/runner/runner_controller.dart';
import 'package:tunhub/ssh/shared_port_card.dart';
import 'package:tunhub/vpn/inbounds_panel.dart';
import 'package:tunhub/vpn/shared_port.dart';
import 'package:tunhub_design_system/tunhub_design_system.dart';
import 'package:tunhub_domain/tunhub_domain.dart';
import 'package:tunhub_profile_compiler/tunhub_profile_compiler.dart';

import 'runner_support.dart';
import 'tt_test.dart' as tt;
import 'vpn_controller_test.dart' as fixtures;

const _hash =
    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
final _ttId = 'd' * 32, _vlessId = 'c' * 32;

SharedPortHolder _holder({bool tls = true}) => (
  id: 'h' * 32,
  protocol: 'vless',
  name: 'Main',
  address: '0.0.0.0',
  tls: tls,
  serverNames: const ['www.example.com'],
);

TlsFrontState _front({
  bool enabled = true,
  List<Object?>? routes,
  Map<String, Object?>? extra,
}) => TlsFrontState.fromJson({
  'observedHash': _hash,
  'installed': enabled,
  'version': enabled ? '2.8' : null,
  'enabled': enabled,
  'active': enabled,
  'http': enabled,
  'acmePort': enabled ? 20001 : 0,
  'groups': [
    {
      'address': '203.0.113.10',
      'tls': enabled ? 'front' : 'busy',
      'tlsProgram': enabled ? null : 'other',
      'default': enabled && routes == null ? _vlessId : null,
      'defaultKind': 'reality',
      'routes':
          routes ??
          (enabled
              ? [
                  {
                    'id': _vlessId,
                    'kind': 'reality',
                    'serverNames': ['www.example.com'],
                    'port': 20010,
                  },
                  {
                    'id': _ttId,
                    'kind': 'tt',
                    'serverNames': ['vpn.example.com'],
                    'port': 20011,
                  },
                ]
              : []),
    },
  ],
  'backends': [
    if (enabled && routes == null) ...[
      {
        'id': _vlessId,
        'address': '203.0.113.10',
        'port': 20010,
        'kind': 'reality',
        'listening': true,
      },
      {
        'id': _ttId,
        'address': '203.0.113.10',
        'port': 20011,
        'kind': 'tt',
        'listening': true,
      },
    ],
  ],
  'drift': false,
  'foreign': <Object?>[],
  // Both resources share one IP: the front cannot be removed.
  'removal': {
    'returns': <Object?>[],
    'crowded': [if (enabled && routes == null) '203.0.113.10'],
    'missing': <Object?>[],
    'busy': <Object?>[],
  },
  ...?extra,
});

Future<void> _sized(
  WidgetTester tester,
  double width,
  double scale,
  Widget child,
) async {
  tester.view.physicalSize = Size(width, 1600);
  tester.view.devicePixelRatio = 1;
  tester.platformDispatcher.textScaleFactorTestValue = scale;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
  await tester.pumpWidget(
    MaterialApp(
      locale: const Locale('ru'),
      supportedLocales: AppLocalizations.supportedLocales,
      localizationsDelegates: AppLocalizations.localizationsDelegates,
      theme: AppTheme.create(Brightness.light),
      home: Scaffold(body: child),
    ),
  );
  await tester.pumpAndSettle();
}

AppLocalizations _l(WidgetTester tester) =>
    AppLocalizations.of(tester.element(find.byType(Scaffold)));

void main() {
  const held = [(address: '*', port: 443)];
  final cases = [
    for (final width in [390.0, 1400.0])
      for (final scale in [1.0, 2.0]) (width, scale),
  ];

  group('VLESS form on 443', () {
    for (final (width, scale) in cases) {
      testWidgets('offers the shared port at $width ×$scale', (tester) async {
        final network = NetworkController(
          reader: const SampleInventoryReader(),
        );
        addTearDown(network.dispose);
        await _sized(
          tester,
          width,
          scale,
          InboundForm(
            serverId: 'fixture',
            network: network,
            motion: MotionPreference.off,
            heldPorts: held,
            sharedPort: (listen, names, tls) => assessSharedPort(
              listen: listen,
              front: null,
              held: held,
              holders: [_holder()],
              names: names,
              tls: tls,
            ),
          ),
        );
        final l = _l(tester);
        final port = find.byKey(const ValueKey('vpn-inbound-port'));
        String text() => tester.widget<TextField>(port).controller!.text;
        // Not a silent 8443: 443 stays, with the choice under it.
        expect(text(), '443');
        expect(find.text(l.frontChoiceShared), findsOneWidget);
        expect(find.text(l.frontRecommended), findsOneWidget);
        expect(find.text(l.frontChoiceSharedHint('Main')), findsOneWidget);
        expect(find.text(l.vpnPortTaken), findsNothing);
        final separate = find.byKey(const ValueKey('shared-port-separate'));
        await tester.ensureVisible(separate);
        await tester.tap(separate);
        await tester.pumpAndSettle();
        expect(text(), '8443');
        final shared = find.byKey(const ValueKey('shared-port-shared'));
        await tester.ensureVisible(shared);
        await tester.tap(shared);
        await tester.pumpAndSettle();
        expect(text(), '443');
        expect(tester.takeException(), isNull);
      });
    }

    testWidgets('says why 443 cannot be shared and takes 8443', (tester) async {
      final network = NetworkController(reader: const SampleInventoryReader());
      addTearDown(network.dispose);
      await _sized(
        tester,
        390,
        2,
        InboundForm(
          serverId: 'fixture',
          network: network,
          motion: MotionPreference.off,
          heldPorts: held,
          sharedPort: (listen, names, tls) => assessSharedPort(
            listen: listen,
            front: null,
            held: held,
            holders: [_holder(tls: false)],
            names: names,
            tls: tls,
          ),
        ),
      );
      final l = _l(tester);
      final port = find.byKey(const ValueKey('vpn-inbound-port'));
      expect(tester.widget<TextField>(port).controller!.text, '8443');
      expect(find.text(l.frontBlockedNotTls), findsOneWidget);
      expect(find.text(l.frontChoiceShared), findsNothing);
      // 443 typed by hand: the reason is the field's error.
      await tester.enterText(port, '443');
      await tester.pumpAndSettle();
      expect(find.text(l.frontBlockedNotTls), findsOneWidget);
      expect(tester.takeException(), isNull);
    });

    testWidgets('an existing front takes 443 without a question', (
      tester,
    ) async {
      final network = NetworkController(reader: const SampleInventoryReader());
      addTearDown(network.dispose);
      await _sized(
        tester,
        1400,
        1,
        InboundForm(
          serverId: 'fixture',
          network: network,
          motion: MotionPreference.off,
          heldPorts: held,
          sharedPort: (listen, names, tls) => assessSharedPort(
            listen: listen,
            front: _front(),
            held: held,
            holders: const [],
            names: names,
            tls: tls,
          ),
        ),
      );
      final l = _l(tester);
      final port = find.byKey(const ValueKey('vpn-inbound-port'));
      expect(tester.widget<TextField>(port).controller!.text, '443');
      expect(find.text(l.frontBehind), findsOneWidget);
      expect(find.text(l.frontChoiceShared), findsNothing);
    });

    testWidgets('editing behind the front keeps 443 without own SNI clash', (
      tester,
    ) async {
      final store = fixtures.MemoryVpn();
      final vpn = fixtures.controller(store, {});
      addTearDown(vpn.dispose);
      final edited = VlessInbound(
        serverId: 'fixture',
        spec: {
          ...fixtures.inbound('fixture', _vlessId).spec,
          'name': 'VLESS-Evgen',
          'listen': '203.0.113.10',
          'port': 443,
          'sni': 'www.example.com',
        },
      );
      await tester.runAsync(() async {
        await vpn.load();
        await vpn.saveInbound(edited);
        await vpn.saveTt(
          TrustTunnelEndpoint(
            serverId: 'fixture',
            spec: {
              ...tt.spec(),
              'id': _ttId,
              'name': 'Home TT',
              'listen': '203.0.113.10',
              'port': 443,
              'domain': 'vpn.example.com',
            },
          ),
        );
      });
      final network = NetworkController(reader: const SampleInventoryReader());
      addTearDown(network.dispose);
      final front = _front();
      await _sized(
        tester,
        390,
        1,
        InboundForm(
          serverId: 'fixture',
          network: network,
          motion: MotionPreference.off,
          inbound: edited,
          heldPorts: const [],
          sharedPort: sharedPortCheck(
            controller: vpn,
            serverId: 'fixture',
            front: front,
            held: const [],
            own: edited.spec,
          ),
        ),
      );
      final l = _l(tester);
      expect(find.text(l.frontBlockedSniRouted), findsNothing);
      expect(find.text(l.frontBehind), findsOneWidget);
      // Changing SNI to another resource's SNI still blocks 443.
      await tester.enterText(
        find.byKey(const ValueKey('vpn-inbound-sni')),
        'vpn.example.com',
      );
      await tester.pumpAndSettle();
      expect(find.text(l.frontBlockedSni('Home TT')), findsOneWidget);
      expect(tester.takeException(), isNull);
    });
  });

  group('merge dialog', () {
    final plan = FrontJoinPlan(
      required: true,
      create: true,
      install: true,
      moves: [(id: _ttId, address: '203.0.113.10', protocol: 'tt')],
      quicOff: [_ttId],
    );
    for (final (width, scale) in cases) {
      testWidgets('names what moves and the QUIC at $width ×$scale', (
        tester,
      ) async {
        bool? confirmed;
        await _sized(
          tester,
          width,
          scale,
          Builder(
            builder: (context) => TextButton(
              onPressed: () async => confirmed = await confirmSharedPort(
                context,
                plan: plan,
                name: (id, protocol) => id == _ttId ? 'Home TT' : protocol,
              ),
              child: const Text('open'),
            ),
          ),
        );
        await tester.tap(find.text('open'));
        await tester.pumpAndSettle();
        final l = _l(tester);
        expect(find.text(l.frontJoinTitle), findsOneWidget);
        expect(find.text(l.frontJoinInstall), findsOneWidget);
        expect(find.byKey(ValueKey('front-join-move-$_ttId')), findsOneWidget);
        expect(find.text(l.frontJoinQuic('Home TT')), findsOneWidget);
        expect(find.text(l.frontJoinBreak), findsOneWidget);
        expect(tester.takeException(), isNull);
        final confirm = find.byKey(const ValueKey('front-join-confirm'));
        await tester.ensureVisible(confirm);
        await tester.tap(confirm);
        await tester.pumpAndSettle();
        expect(confirmed, isTrue);
      });
    }
  });

  testWidgets(
    'the consent sends front=true and turns QUIC off on the device',
    timeout: const Timeout(Duration(seconds: 60)),
    (tester) async {
      final store = fixtures.MemoryVpn();
      final vless = _FrontRemote(store);
      final ttRemote = _TtPlans(store);
      final c = fixtures.controller(store, {
        'one': vless,
        ttTarget('one'): ttRemote,
      });
      addTearDown(c.dispose);
      await tester.runAsync(() async {
        await c.load();
        await c.saveUser(
          VpnUser(id: fixtures.alice, login: 'alice', name: 'Alice'),
        );
        await c.saveTt(
          TrustTunnelEndpoint(
            serverId: 'one',
            spec: {
              ...tt.spec(),
              'name': 'Home TT',
              'listen': '203.0.113.10',
              'quic': true,
            },
          ),
        );
        await c.saveInbound(
          VlessInbound(
            serverId: 'one',
            spec: {
              ...fixtures.inbound('one', _vlessId).spec,
              'listen': '203.0.113.10',
            },
          ),
        );
      });
      late BuildContext context;
      await _sized(
        tester,
        390,
        1,
        Builder(
          builder: (c) {
            context = c;
            return const SizedBox.shrink();
          },
        ),
      );
      await tester.runAsync(() => c.prepareAndApply(serverIds: {'one'}));
      expect(c.error, 'front_confirm');
      expect(c.frontQuestions['one']!.quicOff, [_ttId]);
      expect(vless.flags, [false]);
      expect(vless.submitted, isEmpty);
      final resolving = resolveSharedPort(context, c, 'one');
      await tester.pumpAndSettle();
      expect(find.text('Home TT'), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey('front-join-confirm')));
      var done = false;
      unawaited(resolving.whenComplete(() => done = true));
      for (var i = 0; i < 200 && !done; i++) {
        await tester.pump(const Duration(milliseconds: 50));
        await tester.runAsync(() => Future<void>.delayed(Duration.zero));
      }
      expect(done, isTrue);
      expect(c.error, isNull);
      expect(vless.flags, [false, true]);
      expect(vless.submitted.single['front'], isTrue);
      final endpoint = c.workspace.ttEndpoints.single;
      expect(endpoint.spec['quic'], isFalse);
      await tester.runAsync(() => c.reconcile());
      // The moved endpoint needs no consent of its own: it is behind the
      // front already.
      expect(
        ttRemote.planned.any(
          (p) => ((p['resources'] as List).single as Map)['quic'] == false,
        ),
        isTrue,
      );
    },
  );

  testWidgets('a plan that moves more than agreed asks again', (tester) async {
    final store = fixtures.MemoryVpn();
    final vless = _FrontRemote(store)
      ..movesWithConsent = [
        {'id': _ttId, 'address': '203.0.113.10', 'protocol': 'tt'},
        {'id': 'b' * 32, 'address': '203.0.113.10', 'protocol': 'vless'},
      ];
    final c = fixtures.controller(store, {
      'one': vless,
      ttTarget('one'): _TtPlans(store),
    });
    addTearDown(c.dispose);
    await tester.pump(Duration.zero); // The controller's zero-delay timer.
    await tester.runAsync(() async {
      await c.load();
      await c.saveUser(
        VpnUser(id: fixtures.alice, login: 'alice', name: 'Alice'),
      );
      await c.saveInbound(
        VlessInbound(
          serverId: 'one',
          spec: {
            ...fixtures.inbound('one', _vlessId).spec,
            'listen': '203.0.113.10',
          },
        ),
      );
      await c.prepareAndApply(serverIds: {'one'});
    });
    expect(c.error, 'front_confirm');
    final asked = c.frontQuestions['one']!;
    c.confirmFront('one');
    await tester.runAsync(() => c.prepareAndApply(serverIds: {'one'}));
    // The new plan moves one more inbound: nothing is sent without a new
    // answer.
    expect(c.error, 'front_confirm');
    expect(c.frontQuestions['one']!.consentKey, isNot(asked.consentKey));
    expect(vless.flags, [false, true]);
    expect(vless.submitted, isEmpty);
  });

  group('shared port card', () {
    for (final (width, scale) in cases) {
      testWidgets('groups by IP at $width ×$scale', (tester) async {
        final runner = _runner()..front = _front();
        await _sized(
          tester,
          width,
          scale,
          SingleChildScrollView(
            child: SharedPortCard(controller: runner, serverId: 'fixture'),
          ),
        );
        final l = _l(tester);
        expect(find.text(l.frontTitle), findsOneWidget);
        expect(find.text('203.0.113.10'), findsOneWidget);
        expect(
          find.text(l.frontServerNames('www.example.com')),
          findsOneWidget,
        );
        expect(find.text(l.frontDefault), findsOneWidget);
        expect(
          find.byKey(ValueKey('front-default-203.0.113.10-$_ttId')),
          findsOneWidget,
        );
        // Internal ports only on request.
        expect(find.text('127.0.0.1:20010'), findsNothing);
        await tester.tap(find.text(l.frontDetails));
        await tester.pumpAndSettle();
        expect(find.text('127.0.0.1:20010'), findsOneWidget);
        // Two resources on one IP: removing is unavailable, with the IP.
        final remove = tester.widget<AppDangerButton>(
          find.byKey(const ValueKey('front-disable')),
        );
        expect(remove.onPressed, isNull);
        expect(find.text(l.frontRemoveCrowded('203.0.113.10')), findsOneWidget);
        expect(tester.takeException(), isNull);
        await _dispose(tester, runner);
      });
    }

    for (final (width, scale) in [(390.0, 2.0), (1400.0, 1.0)]) {
      testWidgets('one resource per IP: removal lists the returns at '
          '$width ×$scale', (tester) async {
        final runner = _runner()
          ..front = _front(
            extra: {
              'removal': {
                'returns': [
                  {
                    'id': _vlessId,
                    'kind': 'reality',
                    'address': '203.0.113.10',
                  },
                  {'id': _ttId, 'kind': 'tt', 'address': '2001:db8::5'},
                ],
              },
            },
          );
        await _sized(
          tester,
          width,
          scale,
          SingleChildScrollView(
            child: SharedPortCard(controller: runner, serverId: 'fixture'),
          ),
        );
        final l = _l(tester);
        expect(
          find.byKey(const ValueKey('front-disable-blocked')),
          findsNothing,
        );
        final remove = find.byKey(const ValueKey('front-disable'));
        expect(tester.widget<AppDangerButton>(remove).onPressed, isNotNull);
        await tester.ensureVisible(remove);
        await tester.tap(remove);
        await tester.pumpAndSettle();
        expect(find.text(l.frontRemoveBody), findsOneWidget);
        expect(find.byKey(ValueKey('front-return-$_vlessId')), findsOneWidget);
        expect(find.text('203.0.113.10:443'), findsOneWidget);
        expect(find.text('[2001:db8::5]:443'), findsOneWidget);
        expect(find.text(l.frontRemoveQuic), findsOneWidget);
        expect(find.text(l.frontJoinBreak), findsOneWidget);
        expect(tester.takeException(), isNull);
        await tester.tap(find.text(l.sshCancel));
        await tester.pumpAndSettle();
        await _dispose(tester, runner);
      });
    }

    testWidgets('drift: removed package, hand edit, new IP', (tester) async {
      final runner = _runner()
        ..front = _front(
          extra: {
            'drift': true,
            'active': false,
            'issues': ['package', 'inactive'],
            'pending': ['198.51.100.20'],
          },
        );
      await _sized(
        tester,
        390,
        1,
        SingleChildScrollView(
          child: SharedPortCard(controller: runner, serverId: 'fixture'),
        ),
      );
      final l = _l(tester);
      expect(find.text(l.frontPackageMissing), findsOneWidget);
      expect(find.text(l.frontInactive), findsNothing);
      expect(find.text(l.frontPending('198.51.100.20')), findsOneWidget);
      runner.front = _front(
        extra: {
          'drift': true,
          'issues': ['config'],
        },
      );
      await _sized(
        tester,
        390,
        1,
        SingleChildScrollView(
          child: SharedPortCard(
            key: UniqueKey(),
            controller: runner,
            serverId: 'fixture',
          ),
        ),
      );
      expect(find.text(l.frontEdited), findsOneWidget);
      expect(find.text(l.frontPending('198.51.100.20')), findsNothing);
      await _dispose(tester, runner);
    });

    testWidgets('without a front: one line and Enable', (tester) async {
      final runner = _runner()..front = _front(enabled: false);
      final store = fixtures.MemoryVpn();
      final vpn = fixtures.controller(store, {});
      addTearDown(vpn.dispose);
      await tester.runAsync(() async {
        await vpn.load();
        await vpn.saveInbound(fixtures.inbound('fixture', _vlessId));
      });
      await _sized(
        tester,
        390,
        2,
        SingleChildScrollView(
          child: SharedPortCard(
            controller: runner,
            serverId: 'fixture',
            vpn: vpn,
          ),
        ),
      );
      final l = _l(tester);
      expect(find.text(l.frontSummary), findsOneWidget);
      expect(find.byKey(const ValueKey('front-enable')), findsOneWidget);
      expect(find.byKey(const ValueKey('front-disable')), findsNothing);
      expect(tester.takeException(), isNull);
      await _dispose(tester, runner);
    });

    testWidgets('empty front can be removed; no TLS resources: hidden', (
      tester,
    ) async {
      final runner = _runner()..front = _front(routes: const []);
      await _sized(
        tester,
        1400,
        1,
        SharedPortCard(controller: runner, serverId: 'fixture'),
      );
      final l = _l(tester);
      expect(find.text(l.frontGroupEmpty), findsOneWidget);
      expect(find.byKey(const ValueKey('front-disable-blocked')), findsNothing);
      runner.front = _front(enabled: false);
      await _sized(
        tester,
        1400,
        1,
        SharedPortCard(
          key: UniqueKey(),
          controller: runner,
          serverId: 'fixture',
        ),
      );
      expect(find.byKey(const ValueKey('shared-port-card')), findsNothing);
      await _dispose(tester, runner);
    });
  });
}

/// The runner's poll timer must end before the test's invariants check.
Future<void> _dispose(WidgetTester tester, RunnerController runner) async {
  await tester.pumpWidget(const SizedBox());
  runner.dispose();
}

RunnerController _runner() {
  final store = MemoryRunnerJournal();
  return RunnerController(
    serverId: 'fixture',
    transport: () => FakeRunnerTransport(store),
    identity: () => 'fixture|key',
    password: () => null,
    accessFailure: (_) {},
    store: store,
  );
}

/// A runner whose VLESS plan needs the shared port: the TT endpoint on the
/// same IP:443 moves behind the front and its QUIC goes off.
class _FrontRemote extends fixtures.Remote {
  _FrontRemote(super.store);
  final flags = <Object?>[];
  final submitted = <Map<String, dynamic>>[];

  /// Moves the runner plans once the payload carries `front: true` (the
  /// server changed meanwhile); null: the same as without it.
  List<Map<String, Object?>>? movesWithConsent;
  @override
  Future<RunnerResponse> request(
    RunnerRequest request,
    CancellationToken token, {
    String? sudoPassword,
  }) async {
    final r = request.json;
    final payload = r['payload'] is String
        ? jsonDecode(r['payload'] as String) as Map<String, dynamic>
        : null;
    if (r['action'] == 'vless_plan') {
      flags.add(payload!['front']);
      return RunnerResponse.fromJson(
        response(
          plan: {
            'fingerprint': payload['front'] == true ? 'f' * 64 : 'e' * 64,
            'front': {
              'required': true,
              'create': true,
              'install': false,
              'moves':
                  (payload['front'] == true ? movesWithConsent : null) ??
                  [
                    {'id': _ttId, 'address': '203.0.113.10', 'protocol': 'tt'},
                  ],
              'routes': <Object?>[],
              'quicOff': [_ttId],
            },
          },
        ),
      );
    }
    if (r['action'] == 'submit') {
      // As the fixture, without its expectations (they would run inside
      // the frame clock of the dialog).
      final p = payload!;
      final id = r['id'] as String;
      submitted.add(p);
      submissions[id] = p;
      state = [
        for (final s in p['resources'] as List)
          {
            'id': s['id'],
            'workspaceId': p['workspaceId'],
            'spec': s,
            'confirmed': true,
            'revision': vlessRevision(withoutFrontFlag(p)),
            'publicKey': 'A' * 43,
            'shortId': '0123456789abcdef',
            'clients': [
              for (final u in p['users'] as List)
                {
                  'id': u['id'],
                  'enabled': u['enabled'],
                  'uuid':
                      '${(u['id'] as String).substring(0, 8)}-0000-4000-8000-${(s['id'] as String).substring(0, 12)}',
                },
            ],
          },
      ];
      jobs[id] = {
        'id': id,
        'kind': 'vless_apply',
        'count': r['count'],
        'interval': 1,
        'status': 'succeeded',
        'checkpoint': r['count'],
        'sequence': 1,
        'cancelRequested': false,
        'events': <Object?>[],
      };
      return RunnerResponse.fromJson(response(jobs: [jobs[id]!]));
    }
    return super.request(request, token, sudoPassword: sudoPassword);
  }
}

class _TtPlans extends tt.TtRemote {
  _TtPlans(super.store) {
    busyOnce = false;
  }
  final planned = <Map<String, dynamic>>[];
  @override
  Future<RunnerResponse> request(
    RunnerRequest request,
    CancellationToken token, {
    String? sudoPassword,
  }) async {
    if (request.json['action'] == 'tt_plan') {
      planned.add(
        jsonDecode(request.json['payload'] as String) as Map<String, dynamic>,
      );
    }
    if (request.json['action'] == 'submit') {
      // As the fixture, without its expectations.
      final r = request.json, id = r['id'] as String;
      final p = jsonDecode(r['payload'] as String) as Map<String, dynamic>;
      state = [
        for (final s in p['resources'] as List)
          {
            'id': s['id'],
            'workspaceId': p['workspaceId'],
            'spec': s,
            'confirmed': true,
            'revision': vlessRevision(withoutFrontFlag(p)),
            'publicKey': 'synthetic-public',
            'headerProtectionKey': 'synthetic-header',
            'clients': [
              for (final u in p['users'] as List)
                {
                  'id': u['id'],
                  'enabled': u['enabled'],
                  'username': u['login'],
                  'password': 'synthetic-password-${u['id']}',
                },
            ],
          },
      ];
      jobs[id] = {
        'id': id,
        'kind': 'tt_apply',
        'count': r['count'],
        'interval': 1,
        'status': 'succeeded',
        'checkpoint': r['count'],
        'sequence': 1,
        'cancelRequested': false,
        'events': <Object?>[],
      };
      return RunnerResponse.fromJson({
        'version': 1,
        'code': 'ok',
        'alive': true,
        'jobs': [jobs[id]!],
      });
    }
    return super.request(request, token, sudoPassword: sudoPassword);
  }
}
