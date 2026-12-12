import 'package:flutter_test/flutter_test.dart';
import 'package:tunhub_domain/tunhub_domain.dart';

const _hash =
    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
final _vless = 'a' * 32, _tt = 'b' * 32, _wild = 'c' * 32;

/// A front on two IPs: VLESS REALITY on .10, TT on 0.0.0.0 (both groups),
/// 443 of .30 held by nginx.
Map<String, Object?> _state() => {
  'installed': true,
  'version': '2.8',
  'enabled': true,
  'active': true,
  'observedHash': _hash,
  'http': true,
  'acmePort': 20001,
  'groups': [
    {
      'address': '203.0.113.10',
      'family': 4,
      'tls': 'front',
      'tlsProgram': null,
      'http': 'front',
      'httpProgram': null,
      'default': _vless,
      'defaultKind': 'reality',
      'routes': [
        {
          'id': _vless,
          'kind': 'reality',
          'serverNames': ['www.example.com'],
          'port': 20010,
        },
        {
          'id': _wild,
          'kind': 'tt',
          'serverNames': ['tt.example.net'],
          'port': 20011,
        },
      ],
      'actual': null,
    },
    {
      'address': '203.0.113.20',
      'family': 4,
      'tls': 'front',
      'http': 'front',
      'default': _wild,
      'defaultKind': 'tt',
      'routes': [
        {
          'id': _wild,
          'kind': 'tt',
          'serverNames': ['tt.example.net'],
          'port': 20011,
        },
      ],
    },
    {
      'address': '203.0.113.30',
      'family': 4,
      'tls': 'busy',
      'tlsProgram': 'nginx',
      'http': 'busy',
      'default': null,
      'routes': <Object?>[],
    },
  ],
  'backends': [
    {
      'id': _vless,
      'address': '203.0.113.10',
      'port': 20010,
      'kind': 'reality',
      'listening': true,
    },
    {
      'id': _wild,
      'address': '0.0.0.0',
      'port': 20011,
      'kind': 'tt',
      'listening': false,
    },
  ],
  'runtime': [],
  'drift': false,
  'foreign': [
    {'address': '203.0.113.30', 'port': 443, 'program': 'nginx'},
  ],
};

SharedPortHolder _holder(
  String address, {
  String id = 'd',
  String name = 'Main',
  bool tls = true,
  List<String> names = const ['www.example.com'],
  String protocol = 'vless',
}) => (
  id: id,
  protocol: protocol,
  name: name,
  address: address,
  tls: tls,
  serverNames: names,
);

void main() {
  group('TlsFrontState', () {
    final front = TlsFrontState.fromJson(_state());

    test('reads groups, routes, backends and the foreign listeners', () {
      expect(front.enabled, isTrue);
      expect(front.groups, hasLength(3));
      expect(front.group('203.0.113.10')!.defaultId, _vless);
      expect(front.group('203.0.113.10')!.defaultCandidates, hasLength(2));
      expect(front.group('203.0.113.30')!.tlsProgram, 'nginx');
      expect(front.hasRoutes, isTrue);
      expect(front.silent.single.id, _wild);
      expect(front.foreign.single.program, 'nginx');
    });

    test('reads the removal, the issues and new addresses', () {
      // An older runner names none: removal is possible without routes.
      expect(front.issues, isEmpty);
      expect(front.pending, isEmpty);
      expect(front.canRemove, isTrue);
      final state = TlsFrontState.fromJson({
        ..._state(),
        'issues': ['package', 'inactive'],
        'pending': ['198.51.100.20'],
        'removal': {
          'returns': [
            {'id': _vless, 'kind': 'reality', 'address': '203.0.113.10'},
          ],
          'crowded': ['203.0.113.10'],
          'missing': <Object?>[],
          'busy': <Object?>[],
        },
      });
      expect(state.issues, ['package', 'inactive']);
      expect(state.pending, ['198.51.100.20']);
      expect(state.removal.returns.single.address, '203.0.113.10');
      expect(state.removal.possible, isFalse);
      expect(state.canRemove, isFalse);
      expect(
        TlsFrontState.fromJson({
          ..._state(),
          'removal': {'returns': <Object?>[]},
        }).canRemove,
        isTrue,
      );
    });

    test('carries a new resource where it serves 443', () {
      expect(front.carries('203.0.113.10'), isTrue);
      expect(front.carries('203.0.113.30'), isFalse);
      expect(front.carries('198.51.100.1'), isFalse);
      expect(front.carries('0.0.0.0'), isTrue);
      expect(
        TlsFrontState.fromJson({
          ..._state(),
          'enabled': false,
        }).carries('203.0.113.10'),
        isFalse,
      );
    });

    test('payloads: enable without routes, disable, a new default', () {
      expect(front.enablePayload(), {
        'enabled': true,
        'observedHash': _hash,
        'http': true,
        'acmePort': 0,
        'groups': <Object?>[],
      });
      expect(front.disablePayload(), {'enabled': false, 'observedHash': _hash});
      final payload = front.defaultPayload('203.0.113.10', _wild);
      expect(payload['acmePort'], 20001);
      final groups = payload['groups']! as List;
      // Routes keep the group of their resource; a wildcard has no default.
      expect(groups.map((g) => (g as Map)['address']), [
        '0.0.0.0',
        '203.0.113.10',
      ]);
      expect((groups[0] as Map)['default'], isNull);
      expect(((groups[0] as Map)['routes'] as List).single['id'], _wild);
      expect((groups[1] as Map)['default'], _wild);
      expect(((groups[1] as Map)['routes'] as List).single['id'], _vless);
    });

    test('a default on an address with wildcard routes only', () {
      final groups =
          front.defaultPayload('203.0.113.20', _wild)['groups']! as List;
      final own = groups.cast<Map>().singleWhere(
        (g) => g['address'] == '203.0.113.20',
      );
      expect(own['default'], _wild);
      expect(own['routes'], isEmpty);
    });
  });

  test('FrontJoinPlan reads the plan of a VLESS or TT job', () {
    final plan = FrontJoinPlan.tryParse({
      'required': true,
      'create': true,
      'install': true,
      'moves': [
        {'id': _tt, 'address': '203.0.113.10', 'protocol': 'tt'},
      ],
      'routes': [
        {
          'id': _vless,
          'address': '203.0.113.10',
          'port': 20010,
          'serverNames': ['www.example.com'],
          'protocol': 'vless',
        },
      ],
      'quicOff': [_tt],
    })!;
    expect(plan.required, isTrue);
    expect(plan.create && plan.install, isTrue);
    expect(plan.moves.single.protocol, 'tt');
    expect(plan.routes.single.port, 20010);
    expect(plan.quicOff, [_tt]);
    final reordered = FrontJoinPlan.tryParse({
      'required': true,
      'moves': [
        {'id': 'b', 'address': '203.0.113.5', 'protocol': 'vless'},
        {'id': 'a', 'address': '203.0.113.5', 'protocol': 'tt'},
      ],
    })!;
    final other = FrontJoinPlan.tryParse({
      'required': true,
      'moves': [
        {'id': 'a', 'address': '203.0.113.5', 'protocol': 'tt'},
        {'id': 'b', 'address': '203.0.113.5', 'protocol': 'vless'},
      ],
    })!;
    final more = FrontJoinPlan.tryParse({
      'required': true,
      'create': true,
      'moves': [
        {'id': 'a', 'address': '203.0.113.5', 'protocol': 'tt'},
      ],
    })!;
    expect(reordered.consentKey, other.consentKey);
    expect(more.consentKey, isNot(other.consentKey));
    expect(FrontJoinPlan.tryParse(null), isNull);
    expect(FrontJoinPlan.tryParse({'moves': <Object?>[]}), isNull);
  });

  group('assessSharedPort', () {
    final front = TlsFrontState.fromJson(_state());
    final noFront = TlsFrontState.fromJson({
      'observedHash': _hash,
      'enabled': false,
      'groups': [
        {'address': '203.0.113.10', 'tls': 'busy', 'tlsProgram': 'other'},
      ],
    });
    const held = [(address: '203.0.113.10', port: 443)];

    test('a free 443 is free', () {
      expect(
        assessSharedPort(
          listen: '203.0.113.10',
          front: null,
          held: const [],
          holders: const [],
        ),
        isA<SharedPortFree>(),
      );
    });

    test('our TLS resource on 443 offers the shared port', () {
      final option = assessSharedPort(
        listen: '203.0.113.10',
        front: noFront,
        held: held,
        holders: [_holder('203.0.113.10')],
        names: ['tt.example.org'],
      );
      expect(option, isA<SharedPortJoinable>());
      expect(option.port, sharedTlsPort);
      expect((option as SharedPortJoinable).holders.single.name, 'Main');
    });

    test('the same SNI, case aside, cannot share', () {
      final option = assessSharedPort(
        listen: '203.0.113.10',
        front: null,
        held: held,
        holders: [_holder('0.0.0.0')],
        names: ['WWW.example.com'],
      );
      expect(option, isA<SharedPortBlocked>());
      expect((option as SharedPortBlocked).reason, SharedPortBlock.sniOverlap);
      expect(option.holder, 'Main');
      expect(option.port, separateTlsPort);
    });

    test('a resource without TLS, its own or the holder, cannot share', () {
      for (final (tls, holderTls) in [(false, true), (true, false)]) {
        final option = assessSharedPort(
          listen: '203.0.113.10',
          front: null,
          held: held,
          holders: [_holder('203.0.113.10', tls: holderTls)],
          names: ['a.example'],
          tls: tls,
        );
        expect(
          (option as SharedPortBlocked).reason,
          SharedPortBlock.notTls,
          reason: 'tls=$tls holder=$holderTls',
        );
      }
    });

    test('a busy 443 without our resource is a foreign service', () {
      expect(
        (assessSharedPort(
                  listen: '203.0.113.10',
                  front: null,
                  held: held,
                  holders: const [],
                )
                as SharedPortBlocked)
            .reason,
        SharedPortBlock.foreign,
      );
      // nginx on the IP is foreign even next to our resource elsewhere.
      expect(
        (assessSharedPort(
                  listen: '203.0.113.30',
                  front: front,
                  held: const [(address: '203.0.113.30', port: 443)],
                  holders: const [],
                )
                as SharedPortBlocked)
            .reason,
        SharedPortBlock.foreign,
      );
    });

    test('an existing front takes a new resource without a question', () {
      expect(
        assessSharedPort(
          listen: '203.0.113.10',
          front: front,
          held: held,
          holders: const [],
          names: ['new.example.org'],
        ),
        isA<SharedPortBehindFront>(),
      );
      expect(
        assessSharedPort(
          listen: '0.0.0.0',
          front: front,
          held: held,
          holders: const [],
          names: ['new.example.org'],
        ),
        isA<SharedPortBehindFront>(),
      );
      final clash = assessSharedPort(
        listen: '203.0.113.20',
        front: front,
        held: held,
        holders: const [],
        names: ['TT.example.net'],
      );
      expect((clash as SharedPortBlocked).reason, SharedPortBlock.sniOverlap);
    });

    test('editing a resource behind the front skips its own SNI', () {
      expect(
        assessSharedPort(
          listen: '203.0.113.10',
          front: front,
          held: held,
          holders: const [],
          names: ['WWW.example.com'],
          ownId: _vless,
        ),
        isA<SharedPortBehindFront>(),
      );
      expect(
        assessSharedPort(
          listen: '0.0.0.0',
          front: front,
          held: held,
          holders: const [],
          names: ['tt.example.net'],
          ownId: _wild,
        ),
        isA<SharedPortBehindFront>(),
      );
      final clash =
          assessSharedPort(
                listen: '203.0.113.10',
                front: front,
                held: held,
                holders: [
                  _holder(
                    '0.0.0.0',
                    id: _wild,
                    name: 'Wild TT',
                    names: ['tt.example.net'],
                    protocol: 'tt',
                  ),
                ],
                names: ['TT.example.net'],
                ownId: _vless,
              )
              as SharedPortBlocked;
      expect(clash.reason, SharedPortBlock.sniOverlap);
      expect(clash.holder, 'Wild TT');
    });

    test('with a front elsewhere, our direct holder still joins', () {
      final partial = TlsFrontState.fromJson({
        ..._state(),
        'groups': [
          {'address': '203.0.113.10', 'tls': 'busy', 'tlsProgram': 'other'},
          {'address': '203.0.113.20', 'tls': 'front', 'routes': <Object?>[]},
        ],
      });
      expect(
        assessSharedPort(
          listen: '203.0.113.10',
          front: partial,
          held: held,
          holders: [_holder('203.0.113.10')],
          names: ['b.example'],
        ),
        isA<SharedPortJoinable>(),
      );
    });
  });
}
