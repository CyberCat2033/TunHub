import 'package:tunhub_domain/tunhub_domain.dart';
import 'package:flutter/widgets.dart';
import '../l10n/app_localizations.dart';
import 'shared_port.dart';

/// The listen port of a VLESS inbound or TrustTunnel endpoint form.
///
/// A new resource gets the first of [preferredListenPorts] free on the chosen
/// address, picked again whenever the address changes, until the person types
/// a port of their own; with every preferred port taken the field stays empty.
/// A port known to be taken on the address is shown as the field's error. The
/// runner still checks the binding before applying.
///
/// With [shared], 443 held by the app's own TLS resource or by the shared
/// TLS front is not "taken": the form keeps 443 and says how it is shared,
/// or offers the separate port (owner 2026-12-04: no silent 8443).
final class ListenPortAssist {
  ListenPortAssist({
    required this.listen,
    required this.port,
    required this.held,
    required this.automatic,
    required this.onChanged,
    this.shared,
  }) {
    _text = listen.text;
    listen.addListener(_listenChanged);
    if (automatic) _fill();
  }

  final TextEditingController listen, port;

  /// What holds TCP ports on the server, without the edited resource itself.
  final List<HeldPort> held;

  /// Called when the address changed, so the port and its error redraw.
  final VoidCallback onChanged;

  /// What 443 offers on an address (see [assessSharedPort]); null without
  /// a known front and holders.
  final SharedPortOption Function(String listen)? shared;

  /// The port follows the address; false once the person typed a port.
  bool automatic;
  String _address = '';
  String _text = '';

  /// The trimmed listen address, or null while it is not an IP address yet.
  String? get _listen {
    final value = listen.text.trim();
    return IpAddress.tryParse(value.split('%').first) == null ? null : value;
  }

  void _fill() {
    final address = _listen;
    if (address == null || address == _address) return;
    _address = address;
    port.text = '${_automaticPort(address) ?? ''}';
  }

  int? _automaticPort(String address) => switch (shared?.call(address)) {
    null || SharedPortFree() => freeListenPort(address, held),
    SharedPortBlocked() =>
      listenPortBusy(address, separateTlsPort, held) ? null : separateTlsPort,
    SharedPortBehindFront() || SharedPortJoinable() => sharedTlsPort,
  };

  /// What 443 offers on the current address, or null while the address is
  /// not an IP address or nothing is known about sharing.
  SharedPortOption? get option {
    final address = _listen;
    return address == null ? null : shared?.call(address);
  }

  int? get _port => int.tryParse(port.text.trim());

  /// Whether the resource is saved on 443 through the shared front.
  bool get onSharedPort =>
      _port == sharedTlsPort &&
      switch (option) {
        SharedPortBehindFront() || SharedPortJoinable() => true,
        _ => false,
      };

  /// The person chose the shared 443 or a separate port.
  void choose({required bool shared}) {
    final address = _listen;
    if (address == null) return;
    port.text = shared
        ? '$sharedTlsPort'
        : '${listenPortBusy(address, separateTlsPort, held) ? '' : separateTlsPort}';
    onChanged();
  }

  void _listenChanged() {
    if (listen.text == _text) return; // Selection or focus only.
    _text = listen.text;
    if (automatic) _fill();
    onChanged();
  }

  /// The person edited the port field: it no longer follows the address.
  void typed() => automatic = false;

  String? error(AppLocalizations l) {
    final address = _listen;
    if (address == null) return null;
    final text = port.text.trim();
    if (text.isEmpty) return automatic ? l.vpnPreferredPortsBusy : null;
    final value = int.tryParse(text);
    if (value == sharedTlsPort) {
      switch (option) {
        case SharedPortBehindFront() || SharedPortJoinable():
          return null; // Shared through the front.
        case SharedPortBlocked(:final reason, :final holder)
            when listenPortBusy(address, sharedTlsPort, held) ||
                reason != SharedPortBlock.foreign:
          return sharedPortBlockLabel(l, reason, holder);
        case _:
      }
    }
    return value != null && listenPortBusy(address, value, held)
        ? l.vpnPortTaken
        : null;
  }

  void dispose() => listen.removeListener(_listenChanged);
}
