import 'ip_address.dart';
import 'listen_ports.dart';

/// The shared TLS front on port 443 of a server (runner `front_state`): one
/// HAProxy that routes TLS connections by SNI, without decrypting them, to
/// the VLESS REALITY/TLS inbounds and TrustTunnel endpoints behind it. Every
/// public IP of the server is its own group with its own SNI map and
/// default route.

/// The TLS port the front shares.
const sharedTlsPort = 443;

/// The port a resource is offered when it does not share 443.
const separateTlsPort = 8443;

/// A resource behind the front: the front sends a ClientHello naming one of
/// [serverNames] to `127.0.0.1:[port]`. [kind] is `reality`, `tls` or `tt`.
final class TlsFrontRoute {
  const TlsFrontRoute({
    required this.id,
    required this.kind,
    required this.serverNames,
    required this.port,
  });
  factory TlsFrontRoute.fromJson(Map value) => TlsFrontRoute(
    id: value['id'] as String,
    kind: value['kind'] as String,
    serverNames: [for (final n in value['serverNames'] as List) n as String],
    port: value['port'] as int,
  );
  final String id, kind;
  final List<String> serverNames;

  /// The internal loopback port: a technical value, shown on request.
  final int port;

  /// Whether it can be the group's default route (REALITY or TrustTunnel).
  bool get canBeDefault => kind == 'reality' || kind == 'tt';
}

/// One public address of the server as the front sees it.
final class TlsFrontGroup {
  const TlsFrontGroup({
    required this.address,
    required this.tls,
    this.tlsProgram,
    this.http = 'off',
    this.httpProgram,
    this.defaultId,
    this.defaultKind,
    this.routes = const [],
  });
  factory TlsFrontGroup.fromJson(Map value) => TlsFrontGroup(
    address: value['address'] as String,
    tls: value['tls'] as String,
    tlsProgram: value['tlsProgram'] as String?,
    http: value['http'] as String? ?? 'off',
    httpProgram: value['httpProgram'] as String?,
    defaultId: value['default'] as String?,
    defaultKind: value['defaultKind'] as String?,
    routes: [
      for (final r in value['routes'] as List? ?? const [])
        TlsFrontRoute.fromJson(r as Map),
    ],
  );
  final String address;

  /// 443 here: `front` (the front holds it), `free`, `busy` (held by
  /// [tlsProgram]: `haproxy`, `nginx` or `other`) or `missing` (the address
  /// is gone from the server).
  final String tls;
  final String? tlsProgram;

  /// Port 80 here, the same values as [tls].
  final String http;
  final String? httpProgram;

  /// The route a ClientHello with an unknown SNI goes to; null closes it.
  final String? defaultId;
  final String? defaultKind;
  final List<TlsFrontRoute> routes;

  bool get served => tls == 'front';

  /// The routes that can be chosen as the default of this group.
  List<TlsFrontRoute> get defaultCandidates => [
    for (final r in routes)
      if (r.canBeDefault) r,
  ];
}

/// A resource the front routes to and whether its internal port listens
/// (a disabled inbound or one moved by hand in 3x-ui does not).
typedef TlsFrontBackend = ({
  String id,
  String address,
  int port,
  String kind,
  bool listening,
});

/// What removing the front does (runner `front_state.removal`): each
/// resource behind it goes back to its own IP:443 ([returns]). Possible
/// only when every IP has at most one resource ([crowded] lists those with
/// more; a resource on `0.0.0.0`/`::` counts on every IP), every IP of a
/// resource is still on the server ([missing]) and no other service holds
/// 443 where a resource on `0.0.0.0`/`::` binds again ([busy]).
final class TlsFrontRemoval {
  const TlsFrontRemoval({
    this.returns = const [],
    this.crowded = const [],
    this.missing = const [],
    this.busy = const [],
  });

  factory TlsFrontRemoval.fromJson(Map value) => TlsFrontRemoval(
    returns: [
      for (final r in value['returns'] as List? ?? const [])
        if (r is Map)
          (
            id: r['id'] as String,
            kind: r['kind'] as String,
            address: r['address'] as String,
          ),
    ],
    crowded: [for (final a in value['crowded'] as List? ?? const []) '$a'],
    missing: [for (final a in value['missing'] as List? ?? const []) '$a'],
    busy: [for (final a in value['busy'] as List? ?? const []) '$a'],
  );

  final List<({String id, String kind, String address})> returns;
  final List<String> crowded, missing, busy;

  bool get possible => crowded.isEmpty && missing.isEmpty && busy.isEmpty;
}

/// The runner's `front_state`.
final class TlsFrontState {
  const TlsFrontState({
    required this.observedHash,
    this.installed = false,
    this.version,
    this.enabled = false,
    this.active = false,
    this.http = false,
    this.acmePort = 0,
    this.groups = const [],
    this.backends = const [],
    this.drift = false,
    this.issues = const [],
    this.pending = const [],
    this.removal = const TlsFrontRemoval(),
    this.foreign = const [],
  });

  factory TlsFrontState.fromJson(Map value) => TlsFrontState(
    observedHash: value['observedHash'] as String,
    installed: value['installed'] == true,
    version: value['version'] as String?,
    enabled: value['enabled'] == true,
    active: value['active'] == true,
    http: value['http'] == true,
    acmePort: value['acmePort'] as int? ?? 0,
    groups: [
      for (final g in value['groups'] as List? ?? const [])
        TlsFrontGroup.fromJson(g as Map),
    ],
    backends: [
      for (final b in value['backends'] as List? ?? const [])
        if (b is Map)
          (
            id: b['id'] as String,
            address: b['address'] as String,
            port: b['port'] as int,
            kind: b['kind'] as String,
            listening: b['listening'] == true,
          ),
    ],
    drift: value['drift'] == true,
    issues: [for (final i in value['issues'] as List? ?? const []) '$i'],
    pending: [for (final a in value['pending'] as List? ?? const []) '$a'],
    removal: value['removal'] is Map
        ? TlsFrontRemoval.fromJson(value['removal'] as Map)
        : const TlsFrontRemoval(),
    foreign: [
      for (final e in value['foreign'] as List? ?? const [])
        if (e is Map)
          (
            address: e['address'] as String,
            port: e['port'] as int,
            program: e['program'] as String,
          ),
    ],
  );

  /// The state the next `front_apply` must start from.
  final String observedHash;

  /// Whether HAProxy is installed, and its version.
  final bool installed;
  final String? version;

  /// Whether the server has a front, and whether its service runs.
  final bool enabled, active;

  /// Port 80 (ACME of TrustTunnel certificates) and its loopback port.
  final bool http;
  final int acmePort;
  final List<TlsFrontGroup> groups;
  final List<TlsFrontBackend> backends;

  /// The front's files, service or maps differ from what it was told.
  final bool drift;

  /// Why, as the runner reads it: `package` (HAProxy was removed),
  /// `inactive` (the service stopped), `listener`, `map`, `api` (what runs
  /// differs) and `config` (its files were edited by hand). Nothing is
  /// corrected until the next apply.
  final List<String> issues;

  /// Public IPs that appeared after the last apply: the front takes them at
  /// its next apply.
  final List<String> pending;

  /// What removing the front does, or why it cannot.
  final TlsFrontRemoval removal;

  /// Listeners on 80 and 443 that are not the front.
  final List<({String address, int port, String program})> foreign;

  /// Whether any resource is behind the front.
  bool get hasRoutes => backends.isNotEmpty;

  /// Whether the front can be removed now; its resources (if any) go back
  /// to their own IP:443 in the same job.
  bool get canRemove => enabled && removal.possible;

  /// The group of [address], or null.
  TlsFrontGroup? group(String address) {
    final wanted = IpAddress.tryParse(address.split('%').first)?.canonical;
    return groups.where((g) => g.address == wanted).firstOrNull;
  }

  /// Backends that do not listen on their internal port (drift).
  List<TlsFrontBackend> get silent => [
    for (final b in backends)
      if (!b.listening) b,
  ];

  /// Whether the front would carry a new TLS resource on [listen]:443. A
  /// wildcard address joins every group the front serves.
  bool carries(String listen) {
    if (!enabled) return false;
    final ip = IpAddress.tryParse(listen.split('%').first);
    if (ip == null) return false;
    if (_wildcard(ip)) return groups.any((g) => g.served);
    return group(ip.canonical)?.served ?? false;
  }

  /// The `front_apply` payload that creates a front without routes: it
  /// takes 443 on every public IP not held by another service and port 80
  /// for ACME. Resources join it when they are saved on 443.
  Map<String, Object?> enablePayload() => {
    'enabled': true,
    'observedHash': observedHash,
    'http': true,
    'acmePort': 0,
    'groups': const <Object?>[],
  };

  /// The `front_apply` payload that removes the front ([canRemove]).
  Map<String, Object?> disablePayload() => {
    'enabled': false,
    'observedHash': observedHash,
  };

  /// The `front_apply` payload that keeps every route and makes [routeId]
  /// the default of [address]. Routes are grouped by the address their
  /// resource listens on (`backends`); a wildcard group names no default.
  Map<String, Object?> defaultPayload(String address, String routeId) {
    final routes = <String, TlsFrontRoute>{
      for (final g in groups)
        for (final r in g.routes) r.id: r,
    };
    final byAddress = <String, List<TlsFrontRoute>>{};
    for (final b in backends) {
      final route = routes[b.id];
      if (route != null) byAddress.putIfAbsent(b.address, () => []).add(route);
    }
    byAddress.putIfAbsent(address, () => []);
    String? defaultOf(String key) {
      if (key == address) return routeId;
      if (_wildcard(IpAddress.tryParse(key))) return null;
      return group(key)?.defaultId;
    }

    final keys = byAddress.keys.toList()..sort();
    return {
      'enabled': true,
      'observedHash': observedHash,
      'http': http,
      'acmePort': acmePort,
      'groups': [
        for (final key in keys)
          {
            'address': key,
            'default': defaultOf(key),
            'routes': [
              for (final r in byAddress[key]!)
                {
                  'id': r.id,
                  'kind': r.kind,
                  'serverNames': r.serverNames,
                  'port': r.port,
                },
            ],
          },
      ],
    };
  }
}

bool _wildcard(IpAddress? ip) =>
    ip != null && (ip.canonical == '0.0.0.0' || ip.canonical == '::');

/// A VLESS or TrustTunnel payload without its `front` consent flag: the
/// flag is sent with a request but is no part of the desired state, nor of
/// the revision the runner records (runner v116).
Map<String, Object?> withoutFrontFlag(Map payload) => {
  for (final e in payload.entries)
    if (e.key != 'front') '${e.key}': e.value,
};

/// A resource that moves behind the front in a planned job.
typedef FrontMove = ({String id, String address, String protocol});

/// A route a planned job puts in the front.
typedef FrontPlannedRoute = ({
  String id,
  String address,
  int port,
  List<String> serverNames,
  String protocol,
});

/// The `front` part of a `vless_plan` or `tt_plan`.
final class FrontJoinPlan {
  const FrontJoinPlan({
    required this.required,
    this.create = false,
    this.install = false,
    this.moves = const [],
    this.routes = const [],
    this.quicOff = const [],
  });

  /// The plan's `front`, or null when the job does not touch the front.
  static FrontJoinPlan? tryParse(Object? value) {
    if (value is! Map || value['required'] is! bool) return null;
    return FrontJoinPlan(
      required: value['required'] as bool,
      create: value['create'] == true,
      install: value['install'] == true,
      moves: [
        for (final m in value['moves'] as List? ?? const [])
          if (m is Map)
            (
              id: m['id'] as String,
              address: m['address'] as String,
              protocol: m['protocol'] as String,
            ),
      ],
      routes: [
        for (final r in value['routes'] as List? ?? const [])
          if (r is Map)
            (
              id: r['id'] as String,
              address: r['address'] as String,
              port: r['port'] as int,
              serverNames: [for (final n in r['serverNames'] as List) '$n'],
              protocol: r['protocol'] as String,
            ),
      ],
      quicOff: [for (final id in value['quicOff'] as List? ?? const []) '$id'],
    );
  }

  /// The job needs the person's consent (`front: true` in the payload): it
  /// creates the front or moves a resource that serves clients now.
  final bool required;

  /// The front is created; [install] installs HAProxy first.
  final bool create, install;
  final List<FrontMove> moves;
  final List<FrontPlannedRoute> routes;

  /// TrustTunnel endpoints whose QUIC goes off: not carried by the front.
  final List<String> quicOff;

  /// What the person agrees to: creating the front and the resources that
  /// move behind it. Another plan with a different key needs a new consent.
  String get consentKey => [
    if (create) 'create',
    ...[for (final m in moves) '${m.protocol}:${m.id}@${m.address}']..sort(),
    ...[for (final id in quicOff) 'quic:$id']..sort(),
  ].join('|');
}

/// A TLS resource of the app that listens on 443 directly, from the device's
/// own workspace. [protocol] is `vless` or `tt`; [tls] is false for a VLESS
/// inbound without REALITY or TLS, which the front cannot route.
typedef SharedPortHolder = ({
  String id,
  String protocol,
  String name,
  String address,
  bool tls,
  List<String> serverNames,
});

/// Why a new TLS resource cannot share 443 with what holds it.
enum SharedPortBlock {
  /// The resource itself or the holder is not TLS (VLESS without security).
  notTls,

  /// A server name of the resource is already routed on that address.
  sniOverlap,

  /// A service that is not the app's holds 443 there.
  foreign,
}

/// What 443 on an address offers a new or edited VLESS/TrustTunnel resource.
sealed class SharedPortOption {
  const SharedPortOption();

  /// The port the form offers by itself.
  int get port => switch (this) {
    SharedPortFree() ||
    SharedPortBehindFront() ||
    SharedPortJoinable() => sharedTlsPort,
    SharedPortBlocked() => separateTlsPort,
  };
}

/// 443 is free there: the resource takes it alone.
final class SharedPortFree extends SharedPortOption {
  const SharedPortFree();
}

/// The front already serves that address: the resource goes behind it
/// without a question.
final class SharedPortBehindFront extends SharedPortOption {
  const SharedPortBehindFront();
}

/// The app's TLS [holders] have 443 there and the server can tell them
/// apart by SNI: the person chooses the shared port or a separate one.
final class SharedPortJoinable extends SharedPortOption {
  const SharedPortJoinable(this.holders);
  final List<SharedPortHolder> holders;
}

/// 443 there cannot be shared: [holder] names the app's resource involved,
/// if any.
final class SharedPortBlocked extends SharedPortOption {
  const SharedPortBlocked(this.reason, {this.holder});
  final SharedPortBlock reason;
  final String? holder;
}

/// What 443 on [listen] offers a TLS resource ([tls] false: VLESS without
/// REALITY/TLS) with server [names]. [front] is the server's front state,
/// null when unknown; [held] the TCP ports the server holds without the
/// resource itself; [holders] the app's other resources on 443; [ownId] the
/// edited resource's id, so its own route behind [front] does not clash
/// with it. Unknown is not busy: the runner checks again when planning.
SharedPortOption assessSharedPort({
  required String listen,
  required TlsFrontState? front,
  required Iterable<HeldPort> held,
  required Iterable<SharedPortHolder> holders,
  Iterable<String> names = const [],
  bool tls = true,
  String? ownId,
}) {
  final wanted = {
    for (final n in names)
      if (n.trim().isNotEmpty) n.trim().toLowerCase(),
  };
  bool overlaps(Iterable<String> other) =>
      other.any((n) => wanted.contains(n.toLowerCase()));
  final ip = IpAddress.tryParse(listen.split('%').first);
  final concrete = ip != null && !_wildcard(ip);
  final mine = [
    for (final h in holders)
      if (listenAddressesOverlap(h.address, listen)) h,
  ];
  if (front != null && front.enabled) {
    final group = concrete ? front.group(ip.canonical) : null;
    if (concrete && group != null && group.tls == 'busy' && mine.isEmpty) {
      return const SharedPortBlocked(SharedPortBlock.foreign);
    }
    if (front.carries(listen)) {
      if (!tls) return const SharedPortBlocked(SharedPortBlock.notTls);
      final routed = concrete
          ? (group?.routes ?? const <TlsFrontRoute>[])
          : [for (final g in front.groups) ...g.routes];
      final clash = routed
          .where((r) => r.id != ownId && overlaps(r.serverNames))
          .firstOrNull;
      if (clash != null) {
        final holder = holders
            .where((h) => h.id == clash.id && h.name.trim().isNotEmpty)
            .firstOrNull;
        return SharedPortBlocked(
          SharedPortBlock.sniOverlap,
          holder: holder?.name,
        );
      }
      final direct = mine.where((h) => overlaps(h.serverNames)).firstOrNull;
      if (direct != null) {
        return SharedPortBlocked(
          SharedPortBlock.sniOverlap,
          holder: direct.name,
        );
      }
      return const SharedPortBehindFront();
    }
  }
  if (!listenPortBusy(listen, sharedTlsPort, held) && mine.isEmpty) {
    return const SharedPortFree();
  }
  if (mine.isEmpty) return const SharedPortBlocked(SharedPortBlock.foreign);
  final plain = mine.where((h) => !h.tls).firstOrNull;
  if (!tls || plain != null) {
    return SharedPortBlocked(SharedPortBlock.notTls, holder: plain?.name);
  }
  final clash = mine.where((h) => overlaps(h.serverNames)).firstOrNull;
  if (clash != null) {
    return SharedPortBlocked(SharedPortBlock.sniOverlap, holder: clash.name);
  }
  // A busy 443 the app's resources do not explain is someone else's.
  if (front != null && concrete) {
    final program = front.group(ip.canonical)?.tlsProgram;
    if (program == 'haproxy' || program == 'nginx') {
      return const SharedPortBlocked(SharedPortBlock.foreign);
    }
  }
  return SharedPortJoinable(mine);
}
