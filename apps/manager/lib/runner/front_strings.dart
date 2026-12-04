import '../l10n/app_localizations.dart';

/// Response codes and job failures of the shared TLS front (`front_*`), and
/// the app's own `front_confirm` / `front_moved`.
String frontIssue(AppLocalizations l, String code) => switch (code) {
  'front_conflict' => l.settingsChangedRetry,
  'front_sni_conflict' => l.frontSniConflict,
  'front_address_missing' => l.frontAddressMissing,
  'front_port_busy' => l.frontPortBusy,
  'front_in_use' => l.frontInUse,
  'front_missing' => l.frontMissing,
  'front_unsupported' => l.frontUnsupported,
  'front_package_failed' => l.frontPackageFailed,
  'front_config_failed' => l.frontConfigFailed,
  'front_service_failed' => l.frontServiceFailed,
  'front_rollback_failed' => l.frontRollbackFailed,
  'front_busy' => l.runnerBusy,
  'front_confirm' => l.frontConfirmNeeded,
  'front_moved' => l.frontMoved,
  _ => l.frontFailed,
};

/// Progress events of `front_apply` and of VLESS/TrustTunnel jobs that
/// change the front; null for anything else.
String? frontEvent(AppLocalizations l, String code) => switch (code) {
  'front_preparing' => l.frontPreparing,
  'front_installing' => l.frontInstalling,
  'front_configuring' => l.frontConfiguring,
  'front_applying' => l.frontApplying,
  'front_checking' => l.frontChecking,
  _ => null,
};
