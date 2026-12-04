import 'package:flutter/material.dart';
import 'package:tunhub_design_system/tunhub_design_system.dart';
import 'package:tunhub_domain/tunhub_domain.dart';

import '../l10n/app_localizations.dart';
import '../runner/front_strings.dart';
import '../runner/runner_controller.dart';
import '../vpn/shared_port.dart';
import '../vpn/vpn_controller.dart';

/// "Shared port 443" of a server: the TLS front (HAProxy) that lets VLESS
/// REALITY/TLS and TrustTunnel share 443 of one IP, told apart by SNI.
/// Without a front it is offered when the server has TLS resources; with
/// one it lists each public IP with its resources, server names and
/// default route. Internal ports are technical: they open on request.
class SharedPortCard extends StatefulWidget {
  const SharedPortCard({
    required this.controller,
    required this.serverId,
    this.vpn,
    this.motion = MotionPreference.system,
    super.key,
  });
  final RunnerController controller;
  final String serverId;
  final VpnController? vpn;
  final MotionPreference motion;

  @override
  State<SharedPortCard> createState() => _SharedPortCardState();
}

class _SharedPortCardState extends State<SharedPortCard> {
  String? issue;
  bool working = false;

  RunnerController get c => widget.controller;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      // Read once when the page opens on a ready runner; never connects.
      if (mounted && c.front == null && c.connected && c.installed) {
        c.refreshFront();
      }
    });
  }

  /// Whether the server has a VLESS REALITY/TLS inbound or a TrustTunnel
  /// endpoint of the app.
  bool get _hasTlsResources {
    final vpn = widget.vpn;
    if (vpn == null) return false;
    return vpn.workspace.inbounds.any(
          (r) =>
              r.serverId == widget.serverId &&
              !r.deleted &&
              (r.security == 'reality' || r.security == 'tls'),
        ) ||
        vpn.workspace.ttEndpoints.any(
          (r) => r.serverId == widget.serverId && !r.deleted,
        );
  }

  String _name(String id, String kind) => widget.vpn == null
      ? (kind == 'tt' ? 'TrustTunnel' : 'VLESS')
      : sharedPortResourceName(
          widget.vpn!,
          widget.serverId,
          id,
          kind == 'tt' ? 'tt' : 'vless',
        );

  Future<void> _apply(
    Map<String, Object?> Function(TlsFrontState) payload,
  ) async {
    final front = c.front;
    if (front == null) return;
    setState(() {
      working = true;
      issue = null;
    });
    final ok = await c.applyFront(payload(front));
    if (!mounted) return;
    setState(() {
      working = false;
      issue = ok ? null : (c.responseCode ?? 'front_failed');
    });
  }

  /// Asks before removing the front: what goes back to its own IP:443 and
  /// the short break while the services restart.
  Future<void> _disable(BuildContext context, TlsFrontState front) async {
    final l = AppLocalizations.of(context);
    final theme = Theme.of(context);
    final returns = front.removal.returns;
    final confirmed = await confirmAppDanger(
      context,
      title: l.frontDisableTitle,
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(returns.isEmpty ? l.frontDisableHelp : l.frontRemoveBody),
          if (returns.isNotEmpty) ...[
            const SizedBox(height: AppLayout.gap),
            Text(l.frontRemoveReturns, style: theme.textTheme.titleSmall),
            for (final r in returns)
              ListTile(
                key: ValueKey('front-return-${r.id}'),
                contentPadding: EdgeInsets.zero,
                leading: const Icon(Icons.call_split),
                title: Text(_name(r.id, r.kind)),
                subtitle: Text(
                  r.address.contains(':')
                      ? '[${r.address}]:$sharedTlsPort'
                      : '${r.address}:$sharedTlsPort',
                ),
              ),
            if (returns.any((r) => r.kind == 'tt')) ...[
              const SizedBox(height: AppLayout.smallGap),
              AppNotice(
                message: l.frontRemoveQuic,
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
        ],
      ),
      confirmLabel: l.frontDisable,
      cancelLabel: l.sshCancel,
      confirmKey: const ValueKey('front-disable-confirm'),
    );
    if (!confirmed || !mounted) return;
    await _apply((f) => f.disablePayload());
  }

  /// Why the front cannot be removed now, null when it can.
  String? _removeBlocked(AppLocalizations l, TlsFrontRemoval removal) {
    if (removal.crowded.isNotEmpty) {
      return l.frontRemoveCrowded(removal.crowded.join(', '));
    }
    if (removal.missing.isNotEmpty) {
      return l.frontRemoveMissing(removal.missing.join(', '));
    }
    if (removal.busy.isNotEmpty) {
      return l.frontRemoveBusy(removal.busy.join(', '));
    }
    return null;
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: Listenable.merge([c, widget.vpn]),
    builder: (context, _) {
      final l = AppLocalizations.of(context);
      final theme = Theme.of(context);
      final front = c.front;
      final enabled = front?.enabled ?? false;
      if (!enabled && !_hasTlsResources) return const SizedBox.shrink();
      final job = c.selected?.kind == 'front_apply' ? c.selected : null;
      final running = working || job?.terminal == false;
      final busy = running || c.busy || !c.canRequestAction;
      final blocked = front != null && front.enabled
          ? _removeBlocked(l, front.removal)
          : null;
      return AppSettingsSection(
        key: const ValueKey('shared-port-card'),
        title: l.frontTitle,
        action: IconButton(
          tooltip: l.awgRefresh,
          icon: const Icon(Icons.refresh),
          onPressed: busy ? null : c.refreshFront,
        ),
        child: Padding(
          padding: const EdgeInsets.symmetric(
            horizontal: 16,
            vertical: AppLayout.smallGap,
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (running) ...[
                AppBusyLine(
                  label:
                      frontEvent(l, job?.events.lastOrNull?.code ?? '') ??
                      l.frontPreparing,
                  motion: widget.motion,
                ),
                const SizedBox(height: AppLayout.smallGap),
              ],
              if (issue case final code?)
                AppNotice(message: frontIssue(l, code), error: true),
              if (front == null && c.frontStateIssue != null)
                AppNotice(message: l.frontStateFailed, error: true),
              if (!enabled) ...[
                Text(l.frontSummary),
                const SizedBox(height: AppLayout.smallGap),
                Align(
                  alignment: AlignmentDirectional.centerStart,
                  child: FilledButton.tonal(
                    key: const ValueKey('front-enable'),
                    onPressed: busy || front == null
                        ? null
                        : () => _apply((f) => f.enablePayload()),
                    child: Text(l.frontEnable),
                  ),
                ),
              ] else ...[
                if (front!.issues.contains('package'))
                  AppNotice(
                    key: const ValueKey('front-package-missing'),
                    message: l.frontPackageMissing,
                    error: true,
                  )
                else if (!front.active)
                  AppNotice(message: l.frontInactive, error: true)
                else if (front.issues.contains('config'))
                  AppNotice(
                    key: const ValueKey('front-edited'),
                    message: l.frontEdited,
                    error: true,
                  )
                else if (front.drift)
                  AppNotice(message: l.frontDrift, error: true),
                if (front.pending.isNotEmpty)
                  AppNotice(
                    key: const ValueKey('front-pending'),
                    message: l.frontPending(front.pending.join(', ')),
                    icon: Icons.info_outline,
                  ),
                Text(l.frontEnabledSummary),
                for (final group in front.groups)
                  _Group(
                    group: group,
                    front: front,
                    name: _name,
                    direct: [
                      for (final h
                          in widget.vpn?.sharedPortHolders(widget.serverId) ??
                              const <SharedPortHolder>[])
                        if (listenAddressesOverlap(h.address, group.address))
                          _name(h.id, h.protocol),
                    ],
                    onDefault: busy
                        ? null
                        : (route) => _apply(
                            (f) => f.defaultPayload(group.address, route),
                          ),
                  ),
                AppExpansionTile(
                  key: const ValueKey('front-details'),
                  tilePadding: EdgeInsets.zero,
                  title: Text(l.frontDetails),
                  children: [
                    for (final b in front.backends)
                      ListTile(
                        contentPadding: EdgeInsets.zero,
                        title: Text(_name(b.id, b.kind)),
                        subtitle: SelectableText('127.0.0.1:${b.port}'),
                      ),
                    if (front.acmePort > 0)
                      ListTile(
                        contentPadding: EdgeInsets.zero,
                        title: Text(l.frontAcmePort),
                        subtitle: SelectableText('127.0.0.1:${front.acmePort}'),
                      ),
                    if (front.version case final version?)
                      ListTile(
                        contentPadding: EdgeInsets.zero,
                        title: const Text('HAProxy'),
                        subtitle: Text(version),
                      ),
                  ],
                ),
                const SizedBox(height: AppLayout.smallGap),
                Align(
                  alignment: AlignmentDirectional.centerStart,
                  child: AppDisabledReason(
                    reason: blocked,
                    child: AppDangerButton.text(
                      key: const ValueKey('front-disable'),
                      onPressed: busy || blocked != null
                          ? null
                          : () => _disable(context, front),
                      icon: const Icon(Icons.link_off),
                      child: Text(l.frontDisable),
                    ),
                  ),
                ),
                if (blocked != null)
                  Text(
                    blocked,
                    key: const ValueKey('front-disable-blocked'),
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
              ],
            ],
          ),
        ),
      );
    },
  );
}

/// One public IP of the front: its resources, their server names and the
/// default route, or why the front does not serve it.
class _Group extends StatelessWidget {
  const _Group({
    required this.group,
    required this.front,
    required this.name,
    this.direct = const [],
    this.onDefault,
  });

  /// The app's resources that hold 443 of this IP themselves.
  final List<String> direct;
  final TlsFrontGroup group;
  final TlsFrontState front;
  final String Function(String id, String kind) name;
  final ValueChanged<String>? onDefault;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final theme = Theme.of(context);
    final candidates = group.defaultCandidates;
    final silent = {for (final b in front.silent) b.id};
    return Padding(
      key: ValueKey('front-group-${group.address}'),
      padding: const EdgeInsets.only(top: AppLayout.gap),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(group.address, style: theme.textTheme.titleMedium),
          if (group.tls == 'busy' && direct.isNotEmpty)
            Text(l.frontGroupDirect(direct.join(', ')))
          else if (group.tls == 'busy')
            Text(l.frontGroupBusy)
          else if (group.tls == 'missing')
            Text(l.frontGroupMissing)
          else if (group.routes.isEmpty)
            Text(l.frontGroupEmpty),
          for (final r in group.routes) ...[
            const SizedBox(height: AppLayout.smallGap),
            Text(
              name(r.id, r.kind),
              key: ValueKey('front-route-${group.address}-${r.id}'),
              style: theme.textTheme.titleSmall,
            ),
            Text(
              l.frontServerNames(r.serverNames.join(', ')),
              style: theme.textTheme.bodyMedium,
            ),
            if (silent.contains(r.id))
              Text(
                l.frontBackendSilent,
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.error,
                ),
              ),
            if (r.id == group.defaultId)
              Align(
                alignment: AlignmentDirectional.centerStart,
                child: AppBadge(label: l.frontDefault),
              )
            else if (r.canBeDefault && candidates.length > 1)
              Align(
                alignment: AlignmentDirectional.centerStart,
                child: TextButton(
                  key: ValueKey('front-default-${group.address}-${r.id}'),
                  onPressed: onDefault == null ? null : () => onDefault!(r.id),
                  child: Text(l.frontMakeDefault),
                ),
              ),
          ],
          if (group.routes.isNotEmpty) Text(l.frontDefaultHelp),
        ],
      ),
    );
  }
}
