import 'dart:convert';

import 'package:tunhub_domain/tunhub_domain.dart';
import 'package:tunhub/l10n/app_localizations.dart';
import 'package:tunhub/runner/egress_strings.dart';
import 'package:tunhub/runner/runner_controller.dart';
import 'package:tunhub/runner/runner_panel.dart';
import 'package:tunhub/ssh/client_egress_card.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'runner_support.dart';

class EgressTransport extends FakeRunnerTransport {
  EgressTransport(super.store);
  String planCode = 'ok';
  String newnymCode = 'ok';
  String submitStatus = 'running';
  List<Map<String, Object?>>? submitEvents;
  Map<String, Object?>? stateEgress;
  Map<String, Object?>? newnymEgress;
  @override
  Future<RunnerResponse> request(
    RunnerRequest request,
    CancellationToken cancellation, {
    String? sudoPassword,
  }) async {
    final action = request.json['action'] as String;
    if (action == 'submit' &&
        request.json['kind'] == 'egress_apply' &&
        submitEvents != null) {
      job = runnerJob(
        request.id!,
        kind: 'egress_apply',
        status: submitStatus,
        count: 3,
        interval: 1,
        sequence: submitEvents!.length,
        events: submitEvents,
      );
    }
    if (action == 'egress_tor_newnym') {
      requests.add(request);
      return RunnerResponse.fromJson({
        'version': 1,
        'code': newnymCode,
        'alive': true,
        'jobs': <Object?>[],
        if (newnymEgress != null) 'egress': newnymEgress,
      });
    }
    if (action.startsWith('egress_')) {
      requests.add(request);
      return RunnerResponse.fromJson({
        'version': 1,
        'code': action == 'egress_plan' ? planCode : 'ok',
        'alive': true,
        'jobs': <Object?>[],
        'egress': action == 'egress_plan'
            ? {'fingerprint': 'e' * 64}
            : (stateEgress ?? {'enabled': false, 'observedHash': 'f' * 64}),
      });
    }
    return super.request(request, cancellation, sudoPassword: sudoPassword);
  }
}

void main() {
  late MemoryRunnerJournal store;
  late EgressTransport remote;
  late RunnerController c;
  setUp(() {
    store = MemoryRunnerJournal();
    remote = EgressTransport(store);
    c = RunnerController(
      serverId: 'fixture',
      transport: () => remote,
      identity: () => 'fixture|key',
      password: () => null,
      accessFailure: (_) {},
      store: store,
    );
  });
  tearDown(() => c.dispose());

  Future<void> ready() async {
    await c.prepareInstall();
    await c.applyInstall();
    remote.recoveredAccess = {
      'id': 'a' * 32,
      'port': 2053,
      'basePath': '/',
      'username': 'tunhub',
      'password': 'A' * 43,
      'panelVersion': '3.7.0',
      'xrayVersion': '26.7.28',
    };
    await c.discoverPanel();
  }

  test(
    'egress intent is durable before submit; lost reply keeps its ID',
    () async {
      await ready();
      remote.loseSubmitResponse = true;
      await c.applyEgress(enabled: true, uri: 'vless://fixture');
      expect(remote.submitWithoutPersistence, isFalse);
      expect(remote.submissions, 1);
      expect(c.pending?.json['kind'], 'egress_apply');
      final id = c.pending!.id;
      remote.loseSubmitResponse = false;
      await c.refresh();
      expect(c.selected?.id, id);
      expect(remote.submissions, 1);
      final journal = jsonDecode(store.value!) as Map;
      expect(journal['egress']['observedHash'], 'f' * 64);
    },
  );

  test('a conflicting plan never submits a server mutation', () async {
    await ready();
    remote.planCode = 'egress_conflict';
    expect(await c.applyEgress(enabled: true, uri: 'vless://fixture'), isFalse);
    expect(c.responseCode, 'egress_conflict');
    expect(remote.submissions, 0);
    expect(c.pending, isNull);
  });

  test(
    'saved public endpoint and NAT port take precedence over bind and SSH',
    () {
      final resource = VlessInbound(
        serverId: 'exit',
        spec: {
          ...VlessInbound.defaults(),
          'listen': '10.0.0.2',
          'port': 443,
          'endpoint': 'vpn.example',
          'externalPort': 2443,
          'sni': 'example.com',
          'target': 'example.com:443',
        },
      );
      expect(
        clientEgressDestination(
          row: {'listen': '10.0.0.2', 'port': 443},
          sshHost: 'ssh.example',
          resource: resource,
        ),
        (host: 'vpn.example', port: 2443),
      );
    },
  );

  test(
    'concrete IPv6 listener is retained for the inter-server connection',
    () {
      expect(
        clientEgressDestination(
          row: {'listen': '2001:db8::2', 'port': 8443},
          sshHost: 'ssh.example',
        ),
        (host: '2001:db8::2', port: 8443),
      );
    },
  );

  test(
    'wildcard and local-only listeners fall back to the saved server host',
    () {
      for (final listen in [
        '',
        '0.0.0.0',
        '::',
        '127.0.0.1',
        '::1',
        'fe80::1',
      ]) {
        expect(
          clientEgressDestination(
            row: {'listen': listen, 'port': 8443},
            sshHost: 'ssh.example',
          ),
          (host: 'ssh.example', port: 8443),
          reason: listen,
        );
      }
    },
  );

  testWidgets('saving the same exit again keeps the inbound it follows', (
    tester,
  ) async {
    await ready();
    const link =
        'vless://11111111-2222-4333-8444-555555555555@203.0.113.7:443?type=tcp&security=tls';
    final origin = {'server': 'source', 'panelId': 'b' * 32, 'inboundId': 5};
    Future<Map> applyWith(String? text) async {
      // The fake's earlier apply never ends: start from an idle server.
      c
        ..pending = null
        ..selected = null
        ..jobs = [];
      final before = remote.requests
          .where((r) => r.json['action'] == 'egress_plan')
          .length;
      c.egress = {
        'enabled': true,
        'name': 'Source · exit',
        'uri': '$link#Source',
        'origin': origin,
        'socksPort': 1080,
        'observedHash': 'f' * 64,
      };
      await tester.pumpWidget(
        MaterialApp(
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: Scaffold(
            body: Builder(
              builder: (context) => TextButton(
                onPressed: () => showDialog<void>(
                  context: context,
                  builder: (_) => ClientEgressForm(controller: c),
                ),
                child: const Text('open'),
              ),
            ),
          ),
        ),
      );
      await tester.tap(find.text('open'));
      await tester.pumpAndSettle();
      if (text != null) {
        await tester.enterText(
          find.byKey(const ValueKey('client-egress-uri')),
          text,
        );
      }
      await tester.tap(find.byKey(const ValueKey('client-egress-apply')));
      await tester.pumpAndSettle();
      final plans = remote.requests
          .where((r) => r.json['action'] == 'egress_plan')
          .toList();
      expect(plans, hasLength(before + 1));
      return jsonDecode(plans.last.json['payload'] as String) as Map;
    }

    expect((await applyWith(null))['origin'], origin);
    // Another pasted link is not that inbound any more.
    expect(
      (await applyWith(link.replaceFirst(':443', ':8443')))['origin'],
      isNull,
    );
    await tester.pumpWidget(const SizedBox());
  });

  for (final locale in ['ru', 'en']) {
    testWidgets(
      'egress form fits narrow screen, validates and cancels without effects $locale',
      (tester) async {
        tester.view.devicePixelRatio = 1;
        tester.view.physicalSize = const Size(390, 900);
        addTearDown(tester.view.resetDevicePixelRatio);
        addTearDown(tester.view.resetPhysicalSize);
        c.egress = {'enabled': false, 'observedHash': 'a' * 64};
        await tester.pumpWidget(
          MaterialApp(
            locale: Locale(locale),
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            builder: (context, child) => MediaQuery(
              data: MediaQuery.of(
                context,
              ).copyWith(textScaler: const TextScaler.linear(2)),
              child: child!,
            ),
            home: Scaffold(
              body: Builder(
                builder: (context) => TextButton(
                  onPressed: () => showDialog<void>(
                    context: context,
                    builder: (_) => ClientEgressForm(controller: c),
                  ),
                  child: const Text('open'),
                ),
              ),
            ),
          ),
        );
        await tester.tap(find.text('open'));
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        expect(
          tester
              .widget<TextField>(
                find.byKey(const ValueKey('client-egress-port')),
              )
              .controller!
              .text,
          '1080',
        );
        expect(find.byType(ExpansionTile), findsNothing);
        await tester.enterText(
          find.byKey(const ValueKey('client-egress-uri')),
          'https://invalid.example',
        );
        await tester.tap(find.byKey(const ValueKey('client-egress-apply')));
        await tester.pumpAndSettle();
        expect(remote.submissions, 0);
        expect(find.byType(ClientEgressForm), findsOneWidget);
        expect(tester.takeException(), isNull);
        await tester.tap(find.text(locale == 'ru' ? 'Отмена' : 'Cancel').last);
        await tester.pumpAndSettle();
        expect(find.byType(ClientEgressForm), findsNothing);
        expect(remote.requests, isEmpty);
        await tester.pumpWidget(const SizedBox());
      },
    );
  }

  testWidgets('the egress card names the egress only, without a check', (
    tester,
  ) async {
    c.egress = {
      'enabled': true,
      'observedHash': 'a' * 64,
      'name': 'NL · VLESS',
      'host': '192.0.2.10',
      'port': 443,
      'lastCheck': {'tcpMs': 15, 'checkedAt': 1700000000},
    };
    await tester.pumpWidget(
      MaterialApp(
        locale: const Locale('en'),
        localizationsDelegates: AppLocalizations.localizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        home: Scaffold(
          body: SingleChildScrollView(child: ClientEgressCard(controller: c)),
        ),
      ),
    );
    expect(find.text('NL · VLESS'), findsOneWidget);
    expect(find.textContaining('192.0.2.10'), findsNothing);
    expect(find.textContaining('ms'), findsNothing);
    expect(find.byKey(const ValueKey('client-egress-check')), findsNothing);
    // The card itself opens the settings, as its chevron shows.
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('client-egress-card')),
        matching: find.byIcon(Icons.chevron_right),
      ),
      findsOneWidget,
    );
    await tester.pumpWidget(const SizedBox());
  });

  test(
    'applyEgress supports mode tor and reports Tor progress failures',
    () async {
      await ready();
      remote
        ..submitStatus = 'failed'
        ..submitEvents = [
          {
            'sequence': 1,
            'timestamp': 1789340000,
            'code': 'egress_tor_installing',
            'progress': 0,
            'total': 3,
          },
          {
            'sequence': 2,
            'timestamp': 1789340001,
            'code': 'egress_tor_bootstrapping',
            'progress': 0,
            'total': 3,
          },
          {
            'sequence': 3,
            'timestamp': 1789340002,
            'code': 'egress_tor_bootstrap_timeout',
            'progress': 0,
            'total': 3,
          },
          {
            'sequence': 4,
            'timestamp': 1789340003,
            'code': 'failed',
            'progress': 0,
            'total': 3,
          },
        ];
      expect(
        await c.applyEgress(
          enabled: true,
          mode: 'tor',
          uri: 'ignored',
          origin: const {'server': 'x'},
          wait: true,
        ),
        isFalse,
      );
      final planPayload =
          jsonDecode(
                remote.requests
                        .firstWhere((r) => r.json['action'] == 'egress_plan')
                        .json['payload']
                    as String,
              )
              as Map;
      expect(planPayload['mode'], 'tor');
      expect(planPayload['uri'], '');
      expect(planPayload.containsKey('origin'), isFalse);
      expect(c.responseCode, 'egress_tor_bootstrap_timeout');
    },
  );

  test('egressTorNewnym updates egress on ok and cooldown refusal', () async {
    await ready();
    remote.newnymEgress = {
      'enabled': true,
      'mode': 'tor',
      'name': 'Tor',
      'socksPort': 1080,
      'observedHash': 'a' * 64,
      'tor': {
        'serviceActive': true,
        'bootstrapped': 100,
        'circuitChangedAt': 1797084000.0,
        'cooldownSec': 10,
        'socksPort': 9150,
        'dnsPort': 9153,
      },
    };
    expect(await c.egressTorNewnym(), isTrue);
    expect(c.responseCode, 'ok');
    expect(c.egress?['tor']['cooldownSec'], 10);
    final journal = jsonDecode(store.value!) as Map;
    expect(journal['egress']['tor']['cooldownSec'], 10);

    remote.newnymCode = 'egress_tor_newnym_cooldown';
    remote.newnymEgress = {
      ...remote.newnymEgress!,
      'tor': {...remote.newnymEgress!['tor'] as Map, 'cooldownSec': 7},
    };
    expect(await c.egressTorNewnym(), isFalse);
    expect(c.responseCode, 'egress_tor_newnym_cooldown');
    expect(c.egress?['tor']['cooldownSec'], 7);

    remote.newnymCode = 'egress_tor_control_failed';
    remote.newnymEgress = null;
    expect(await c.egressTorNewnym(), isFalse);
    expect(c.responseCode, 'egress_tor_control_failed');
  });

  test('egress_tor_* codes and events map in EN and RU', () {
    for (final locale in ['en', 'ru']) {
      final l = lookupAppLocalizations(Locale(locale));
      expect(
        egressIssue(l, 'egress_tor_package_failed'),
        l.egressTorPackageFailed,
      );
      expect(
        egressIssue(l, 'egress_tor_service_failed'),
        l.egressTorServiceFailed,
      );
      expect(
        egressIssue(l, 'egress_tor_bootstrap_timeout'),
        l.egressTorBootstrapTimeout,
      );
      expect(
        egressIssue(l, 'egress_tor_control_failed'),
        l.egressTorControlFailed,
      );
      expect(
        egressIssue(l, 'egress_tor_newnym_cooldown'),
        l.egressTorNewnymCooldown,
      );
      expect(
        runnerEventLabel(l, 'egress_tor_installing'),
        l.egressTorInstalling,
      );
      expect(
        runnerEventLabel(l, 'egress_tor_bootstrapping'),
        l.egressTorBootstrapping,
      );
    }
  });

  testWidgets(
    'ClientEgressForm selects Tor, hides VLESS fields, and applies mode tor',
    (tester) async {
      await ready();
      c.egress = {'enabled': false, 'observedHash': 'f' * 64};
      await tester.pumpWidget(
        MaterialApp(
          locale: const Locale('en'),
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: Scaffold(
            body: Builder(
              builder: (context) => TextButton(
                onPressed: () => showDialog<void>(
                  context: context,
                  builder: (_) => ClientEgressForm(controller: c),
                ),
                child: const Text('open'),
              ),
            ),
          ),
        ),
      );
      await tester.tap(find.text('open'));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('client-egress-uri')), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey('client-egress-server')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('app-choice-tor')));
      await tester.pumpAndSettle();

      expect(find.byKey(const ValueKey('client-egress-uri')), findsNothing);
      expect(find.byKey(const ValueKey('client-egress-inbound')), findsNothing);
      expect(
        find.byKey(const ValueKey('client-egress-tor-warning')),
        findsOneWidget,
      );
      expect(find.byKey(const ValueKey('client-egress-port')), findsOneWidget);

      await tester.tap(find.byKey(const ValueKey('client-egress-apply')));
      await tester.pumpAndSettle();
      final plan = remote.requests.lastWhere(
        (r) => r.json['action'] == 'egress_plan',
      );
      final payload = jsonDecode(plan.json['payload'] as String) as Map;
      expect(payload['mode'], 'tor');
      expect(payload['uri'], '');
      expect(payload.containsKey('origin'), isFalse);
      expect(payload['socksPort'], 1080);
      expect(find.byType(ClientEgressForm), findsNothing);
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets(
    'ClientEgressForm switches from active Tor to VLESS while preserving SOCKS port',
    (tester) async {
      await ready();
      c.egress = {
        'enabled': true,
        'mode': 'tor',
        'name': 'Tor',
        'socksPort': 1080,
        'observedHash': 'f' * 64,
      };
      const vless =
          'vless://11111111-2222-4333-8444-555555555555@203.0.113.7:443?type=tcp&security=tls';
      await tester.pumpWidget(
        MaterialApp(
          locale: const Locale('en'),
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: Scaffold(body: ClientEgressForm(controller: c)),
        ),
      );
      expect(
        find.byKey(const ValueKey('client-egress-tor-warning')),
        findsOneWidget,
      );
      expect(
        tester
            .widget<TextField>(find.byKey(const ValueKey('client-egress-port')))
            .enabled,
        isFalse,
      );

      await tester.tap(find.byKey(const ValueKey('client-egress-server')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('app-choice-vless://')));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('client-egress-uri')), findsOneWidget);
      await tester.enterText(
        find.byKey(const ValueKey('client-egress-uri')),
        vless,
      );
      await tester.tap(find.byKey(const ValueKey('client-egress-apply')));
      await tester.pumpAndSettle();
      final plan = remote.requests.lastWhere(
        (r) => r.json['action'] == 'egress_plan',
      );
      final payload = jsonDecode(plan.json['payload'] as String) as Map;
      expect(payload['mode'], 'vless');
      expect(payload['uri'], vless);
      expect(payload['socksPort'], 1080);
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets(
    'ClientEgressCard renders active Tor, triggers NEWNYM and counts down 10s cooldown',
    (tester) async {
      await ready();
      c.egress = {
        'enabled': true,
        'mode': 'tor',
        'name': 'Tor',
        'socksPort': 1080,
        'observedHash': 'a' * 64,
        'lastCheck': {'tcp': true, 'udp': false, 'udpDns': true, 'tcpMs': 340},
        'tor': {
          'serviceActive': true,
          'bootstrapped': 100,
          'circuitChangedAt': 1797084000.0,
          'cooldownSec': 0,
          'socksPort': 9150,
          'dnsPort': 9153,
        },
      };
      remote.newnymEgress = {
        ...c.egress!,
        'tor': {...c.egress!['tor'] as Map, 'cooldownSec': 10},
      };
      await tester.pumpWidget(
        MaterialApp(
          locale: const Locale('en'),
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: Scaffold(
            body: SingleChildScrollView(child: ClientEgressCard(controller: c)),
          ),
        ),
      );
      final l = lookupAppLocalizations(const Locale('en'));
      expect(find.text(l.egressTorSubtitleMs(340)), findsOneWidget);
      expect(find.text(l.egressTorChipActive), findsOneWidget);
      expect(find.text(l.egressTorChipUdpBlocked), findsOneWidget);
      expect(find.text(l.egressTorNewCircuit), findsOneWidget);

      await tester.tap(find.byKey(const ValueKey('client-egress-newnym')));
      await tester.pump();
      await tester.pump();
      expect(
        remote.requests.where((r) => r.json['action'] == 'egress_tor_newnym'),
        hasLength(1),
      );
      expect(find.text(l.egressTorCooldown(10)), findsOneWidget);

      // Tapping the disabled cooldown button must not fall through and open the dialog.
      await tester.tap(find.byKey(const ValueKey('client-egress-newnym')));
      await tester.pump();
      expect(find.byType(ClientEgressForm), findsNothing);

      await tester.pump(const Duration(seconds: 1));
      expect(find.text(l.egressTorCooldown(9)), findsOneWidget);
      await tester.pump(const Duration(seconds: 9));
      expect(find.text(l.egressTorNewCircuit), findsOneWidget);

      // Inactive Tor service shows an error notice.
      c.egress = {
        ...c.egress!,
        'tor': {
          ...c.egress!['tor'] as Map,
          'serviceActive': false,
          'cooldownSec': 0,
        },
      };
      await tester.pumpWidget(
        MaterialApp(
          locale: const Locale('en'),
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: Scaffold(
            body: SingleChildScrollView(child: ClientEgressCard(controller: c)),
          ),
        ),
      );
      expect(
        find.byKey(const ValueKey('client-egress-tor-inactive')),
        findsOneWidget,
      );
      await tester.pumpWidget(const SizedBox());
    },
  );

  for (final width in [390.0, 700.0, 1000.0, 1400.0]) {
    for (final locale in ['en', 'ru']) {
      testWidgets(
        'Tor egress card and form fit width $width with 2x textScale ($locale)',
        (tester) async {
          tester.view.devicePixelRatio = 1;
          tester.view.physicalSize = Size(width, 900);
          addTearDown(tester.view.resetDevicePixelRatio);
          addTearDown(tester.view.resetPhysicalSize);
          c.egress = {
            'enabled': true,
            'mode': 'tor',
            'name': 'Tor',
            'socksPort': 1080,
            'observedHash': 'a' * 64,
            'lastCheck': {'tcpMs': 340},
            'tor': {
              'serviceActive': true,
              'bootstrapped': 100,
              'circuitChangedAt': 1797084000.0,
              'cooldownSec': 5,
              'socksPort': 9150,
              'dnsPort': 9153,
            },
          };
          await tester.pumpWidget(
            MaterialApp(
              locale: Locale(locale),
              localizationsDelegates: AppLocalizations.localizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              builder: (context, child) => MediaQuery(
                data: MediaQuery.of(
                  context,
                ).copyWith(textScaler: const TextScaler.linear(2)),
                child: child!,
              ),
              home: Scaffold(
                body: SingleChildScrollView(
                  child: Column(
                    children: [
                      ClientEgressCard(controller: c),
                      ClientEgressForm(controller: c),
                    ],
                  ),
                ),
              ),
            ),
          );
          await tester.pump();
          expect(tester.takeException(), isNull);
          expect(
            find.byKey(const ValueKey('client-egress-newnym')),
            findsOneWidget,
          );
          expect(
            find.byKey(const ValueKey('client-egress-tor-warning')),
            findsOneWidget,
          );
          await tester.pumpWidget(const SizedBox());
        },
      );
    }
  }
}
