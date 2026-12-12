import 'package:flutter/material.dart';
import 'package:tunhub_design_system/tunhub_design_system.dart';
import 'package:tunhub_domain/tunhub_domain.dart';

import '../l10n/app_localizations.dart';
import 'listen_port_assist.dart';
import 'vpn_controller.dart';

/// The shared port 443 in the VLESS and TrustTunnel forms and cards: how a
/// resource on 443 shares it with the app's other TLS resources through the
/// server's TLS front (HAProxy, routing by SNI), and the person's consent
/// before the front is created or a working resource moves behind it.

/// Why 443 cannot be shared, as a short sentence.
String sharedPortBlockLabel(
  AppLocalizations l,
  SharedPortBlock reason,
  String? holder,
) => switch (reason) {
  SharedPortBlock.notTls => l.frontBlockedNotTls,
  SharedPortBlock.foreign => l.frontBlockedForeign,
  SharedPortBlock.sniOverlap =>
    holder == null || holder.isEmpty
        ? l.frontBlockedSniRouted
        : l.frontBlockedSni(holder),
};

String _protocolName(String protocol) =>
    protocol == 'tt' ? 'TrustTunnel' : 'VLESS';

/// The name the person gave resource [id] of [serverId], or its protocol.
String sharedPortResourceName(
  VpnController controller,
  String serverId,
  String id,
  String protocol,
) {
  final spec = [
    for (final r in controller.workspace.inbounds)
      if (r.serverId == serverId) r.spec,
    for (final r in controller.workspace.ttEndpoints)
      if (r.serverId == serverId) r.spec,
  ].where((s) => s['id'] == id).firstOrNull;
  final name = '${spec?['name'] ?? ''}'.trim();
  return name.isEmpty ? _protocolName(protocol) : name;
}

/// What 443 on an address offers a resource edited in a form, for the
/// form's current server [names] and whether it is TLS.
typedef SharedPortCheck =
    SharedPortOption Function(String listen, List<String> names, bool tls);

/// The [SharedPortCheck] of a resource of [serverId]: [own] is its saved
/// spec (null when new), [front] the server's front as last read.
SharedPortCheck sharedPortCheck({
  required VpnController controller,
  required String serverId,
  required TlsFrontState? front,
  required List<HeldPort> held,
  Map<String, Object?>? own,
}) {
  final holders = controller.sharedPortHolders(serverId, own: own);
  return (listen, names, tls) => assessSharedPort(
    listen: listen,
    front: front,
    held: held,
    holders: holders,
    names: names,
    tls: tls,
    ownId: own?['id'] as String?,
  );
}

/// Under the listen port of a VLESS or TrustTunnel form: the choice between
/// the shared 443 and a separate port, the note that the resource goes
/// behind the existing front, or why 443 cannot be shared.
class SharedPortSection extends StatelessWidget {
  const SharedPortSection({
    required this.assist,
    this.quic = false,
    this.moving = false,
    super.key,
  });
  final ListenPortAssist assist;

  /// A TrustTunnel endpoint: QUIC is off behind the front.
  final bool quic;

  /// Opened from "move to 443": the clients' port changes.
  final bool moving;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final option = assist.option;
    final port = int.tryParse(assist.port.text.trim());
    final children = <Widget>[
      ...switch (option) {
        SharedPortJoinable(:final holders)
            when port == sharedTlsPort || port == separateTlsPort =>
          [
            AppOptionCard(
              key: const ValueKey('shared-port-shared'),
              icon: Icons.call_merge,
              title: l.frontChoiceShared,
              badge: l.frontRecommended,
              description: l.frontChoiceSharedHint(
                holders
                    .map(
                      (h) => h.name.trim().isEmpty
                          ? _protocolName(h.protocol)
                          : h.name.trim(),
                    )
                    .join(', '),
              ),
              selected: port == sharedTlsPort,
              onTap: () => assist.choose(shared: true),
            ),
            AppOptionCard(
              key: const ValueKey('shared-port-separate'),
              icon: Icons.call_split,
              title: l.frontChoiceSeparate,
              description: l.frontChoiceSeparateHint,
              selected: port != sharedTlsPort,
              onTap: () => assist.choose(shared: false),
            ),
          ],
        SharedPortBehindFront() when port == sharedTlsPort => [
          AppFormHint(l.frontBehind, key: const ValueKey('shared-port-behind')),
        ],
        SharedPortBlocked(:final reason, :final holder)
            when port != sharedTlsPort && assist.automatic =>
          [
            AppFormHint(
              sharedPortBlockLabel(l, reason, holder),
              key: const ValueKey('shared-port-blocked'),
            ),
          ],
        _ => const <Widget>[],
      },
      if (quic && assist.onSharedPort) AppFormHint(l.frontQuicOff),
      if (moving && port == sharedTlsPort)
        AppNotice(
          key: const ValueKey('shared-port-moving'),
          message: l.frontMoveWarning,
          icon: Icons.sync_alt,
          margin: EdgeInsets.zero,
        ),
    ];
    if (children.isEmpty) return const SizedBox.shrink();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        for (var i = 0; i < children.length; i++) ...[
          if (i > 0) const SizedBox(height: AppLayout.smallGap),
          children[i],
        ],
      ],
    );
  }
}

/// Asks before a job creates the shared front or moves a working resource
/// behind it: what moves, which QUIC goes off, the short break.
Future<bool> confirmSharedPort(
  BuildContext context, {
  required FrontJoinPlan plan,
  required String Function(String id, String protocol) name,
}) async {
  final result = await showDialog<bool>(
    context: context,
    builder: (context) {
      final l = AppLocalizations.of(context);
      final theme = Theme.of(context);
      // Only TrustTunnel has QUIC.
      final quic = plan.quicOff;
      return AppFormDialog(
        icon: Icons.call_merge,
        title: Text(l.frontJoinTitle),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(l.frontJoinBody),
            if (plan.install) ...[
              const SizedBox(height: AppLayout.smallGap),
              Text(l.frontJoinInstall),
            ],
            if (plan.moves.isNotEmpty) ...[
              const SizedBox(height: AppLayout.gap),
              Text(l.frontJoinMoves, style: theme.textTheme.titleSmall),
              for (final m in plan.moves)
                ListTile(
                  key: ValueKey('front-join-move-${m.id}'),
                  contentPadding: EdgeInsets.zero,
                  leading: const Icon(Icons.swap_horiz),
                  title: Text(name(m.id, m.protocol)),
                  subtitle: Text(_protocolName(m.protocol)),
                ),
            ],
            if (quic.isNotEmpty) ...[
              const SizedBox(height: AppLayout.smallGap),
              AppNotice(
                key: const ValueKey('front-join-quic'),
                message: l.frontJoinQuic(
                  quic.map((id) => name(id, 'tt')).join(', '),
                ),
                icon: Icons.info_outline,
                margin: EdgeInsets.zero,
              ),
            ],
            const SizedBox(height: AppLayout.smallGap),
            AppNotice(
              message: l.frontJoinBreak,
              icon: Icons.timer_outlined,
              margin: EdgeInsets.zero,
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: Text(l.sshCancel),
          ),
          FilledButton(
            key: const ValueKey('front-join-confirm'),
            onPressed: () => Navigator.pop(context, true),
            child: Text(l.frontJoinConfirm),
          ),
        ],
      );
    },
  );
  return result == true;
}

/// After a save of [target] stopped at the shared port (`front_confirm`):
/// asks the person, then plans again with `front: true`. TrustTunnel
/// endpoints whose QUIC the job turns off are saved with `quic: false`, so
/// profiles no longer offer QUIC: the endpoint of [target] itself before
/// the plan, one moved by a VLESS job after that job is sent.
Future<void> resolveSharedPort(
  BuildContext context,
  VpnController controller,
  String target,
) async {
  final plan = controller.frontQuestions[target];
  if (controller.error != 'front_confirm' || plan == null) return;
  final server = vpnServerId(target);
  if (!await confirmSharedPort(
    context,
    plan: plan,
    name: (id, protocol) =>
        sharedPortResourceName(controller, server, id, protocol),
  )) {
    return;
  }
  controller.confirmFront(target);
  final quic = [
    for (final r in controller.workspace.ttEndpoints)
      if (r.serverId == server &&
          !r.deleted &&
          plan.quicOff.contains(r.id) &&
          r.spec['quic'] == true)
        r,
  ];
  Future<void> quicOff() async {
    for (final r in quic) {
      await controller.saveTt(
        TrustTunnelEndpoint(serverId: server, spec: {...r.spec, 'quic': false}),
      );
    }
  }

  final own = isTtTarget(target);
  if (own) await quicOff();
  await controller.prepareAndApply(serverIds: {target});
  if (!own && quic.isNotEmpty && controller.error == null) {
    await quicOff();
    // The VLESS job runs now: the endpoint follows when the server is free.
    await controller.prepareAndApply(
      serverIds: {ttTarget(server)},
      background: true,
    );
  }
}

/// Under a VLESS or TrustTunnel card: the route behind the front no longer
/// reaches the resource (changed by hand), or the resource could move to
/// 443 through the shared port (never by itself: clients change port).
class SharedPortCardNote extends StatelessWidget {
  const SharedPortCardNote({
    required this.controller,
    required this.serverId,
    required this.target,
    required this.spec,
    required this.front,
    this.tt = false,
    this.onMove,
    super.key,
  });
  final VpnController controller;

  /// A TrustTunnel endpoint (else a VLESS inbound).
  final bool tt;
  final String serverId, target;
  final Map<String, Object?> spec;
  final TlsFrontState? front;

  /// Opens the form on 443; null hides the hint.
  final VoidCallback? onMove;

  /// Whether [spec] could share 443 of its address with what holds it.
  static bool canMove(
    VpnController controller,
    String serverId,
    Map<String, Object?> spec,
    TlsFrontState? front, {
    bool tt = false,
  }) {
    final listen = spec['listen'];
    if (spec['enabled'] != true ||
        spec['deleted'] == true ||
        spec.containsKey('adoption') ||
        spec['port'] == sharedTlsPort ||
        listen is! String) {
      return false;
    }
    final tls =
        tt || spec['security'] == 'reality' || spec['security'] == 'tls';
    if (!tls) return false;
    final holders = controller.sharedPortHolders(serverId, own: spec);
    // A hint only next to a TLS resource on 443 of the same address.
    if (!holders.any((h) => listenAddressesOverlap(h.address, listen)) &&
        !(front?.carries(listen) ?? false)) {
      return false;
    }
    final option = assessSharedPort(
      listen: listen,
      front: front,
      held: const [],
      holders: holders,
      names: ['${(tt ? spec['domain'] : spec['sni']) ?? ''}'],
      ownId: spec['id'] as String?,
    );
    return option is SharedPortJoinable || option is SharedPortBehindFront;
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final id = spec['id'] as String?;
    if (id != null && controller.frontMoved(target, id)) {
      return AppNotice(
        key: ValueKey('front-moved-$id'),
        message: l.frontMoved,
        error: true,
        icon: Icons.link_off,
        margin: const EdgeInsets.only(top: AppLayout.smallGap),
      );
    }
    if (onMove == null || !canMove(controller, serverId, spec, front, tt: tt)) {
      return const SizedBox.shrink();
    }
    return AppNotice(
      key: ValueKey('front-move-$id'),
      message: l.frontHintMove,
      icon: Icons.call_merge,
      margin: const EdgeInsets.only(top: AppLayout.smallGap),
      action: TextButton(
        key: ValueKey('front-move-action-$id'),
        onPressed: onMove,
        child: Text(l.frontHintAction),
      ),
    );
  }
}
