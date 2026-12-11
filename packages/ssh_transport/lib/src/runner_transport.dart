import 'dart:convert';
import 'dart:typed_data';

import 'package:tunhub_domain/tunhub_domain.dart';
import 'command_executor.dart';
import 'privilege_runner.dart';
import 'runner_bundle.g.dart';
import 'panel_api.dart';

/// Only the bundled installer and schema-validated RPC reach this adapter.
final class SshRunnerTransport implements RunnerTransport {
  SshRunnerTransport(this.executor);
  final SshCommandExecutor executor;
  String? _sessionUid;
  @override
  String get bundledRelease => runnerRelease;
  static String quote(String text) => "'${text.replaceAll("'", "'\\''")}'";
  static String python(String source) =>
      '/usr/bin/python3 -I -c ${quote(source)}';

  @override
  Future<RunnerInstallation> inspect(CancellationToken cancellation) async {
    final result = await executor.execute(
      python('$runnerInspector\nprint(json.dumps(inspect_runner()))'),
      cancellation,
      limit: 8192,
    );
    if (!result.succeeded) throw const RunnerFailure(RunnerIssue.prerequisites);
    try {
      return RunnerInstallation.fromJson(decodeRunnerObject(result.output));
    } catch (_) {
      throw const RunnerFailure(RunnerIssue.invalidResponse);
    }
  }

  @override
  Future<RunnerInstallation> install(
    RunnerInstallation plan,
    CancellationToken cancellation, {
    String? sudoPassword,
  }) async {
    if (!plan.supported) throw const RunnerFailure(RunnerIssue.prerequisites);
    if (plan.state == 'conflict') {
      throw const RunnerFailure(RunnerIssue.conflict);
    }
    if (plan.release != null &&
        plan.release != bundledRelease &&
        !plan.upgradable) {
      throw const RunnerFailure(RunnerIssue.incompatible);
    }
    final result = await _privileged(
      python(runnerInstaller),
      '{"fingerprint":${jsonEncode(plan.fingerprint)},"bundle":$runnerBundle}',
      cancellation,
      sudoPassword: sudoPassword,
      timeout: const Duration(minutes: 4),
    );
    if (!result.succeeded) throw const RunnerFailure(RunnerIssue.installFailed);
    try {
      final installed = RunnerInstallation.fromJson(
        decodeRunnerObject(result.output),
      );
      if (installed.release != bundledRelease || !installed.active) {
        throw const FormatException('install_not_confirmed');
      }
      return installed;
    } catch (_) {
      throw const RunnerFailure(RunnerIssue.installFailed);
    }
  }

  // The installer retains predecessor directories, so RPC must follow the
  // version configured in tunhub-runner.service, falling back to the newest
  // installed directory only if the unit file is missing or unparseable.
  static String rpcDispatchSource({
    String unitPath = '/etc/systemd/system/tunhub-runner.service',
    String runnerBase = '/usr/local/lib/tunhub-runner',
  }) =>
      "import os, glob, re, sys\n"
      "unit = ${jsonEncode(unitPath)}\n"
      "base = ${jsonEncode(runnerBase)}\n"
      "pat = re.escape(base) + r'/v\\d+/runner\\.py'\n"
      "try:\n"
      "    with open(unit) as f:\n"
      "        for line in f:\n"
      "            s = line.strip()\n"
      "            if s.startswith('ExecStart='):\n"
      "                m = re.search(pat, s)\n"
      "                if m and os.path.isfile(m.group(0)):\n"
      "                    os.execv('/usr/bin/python3', ['/usr/bin/python3', '-I', m.group(0), 'rpc'])\n"
      "except OSError:\n"
      "    pass\n"
      "def _v(x):\n"
      "    try: return int(x.split('/v')[1].split('/')[0])\n"
      "    except Exception: return 0\n"
      "candidates = sorted(glob.glob(base + '/v*/runner.py'), key=_v)\n"
      "if candidates:\n"
      "    os.execv('/usr/bin/python3', ['/usr/bin/python3', '-I', candidates[-1], 'rpc'])\n"
      "sys.exit(1)";

  static String get _rpcDispatchCommand => python(rpcDispatchSource());

  @override
  Future<RunnerResponse> request(
    RunnerRequest request,
    CancellationToken cancellation, {
    String? sudoPassword,
  }) async {
    validateRunnerRequest(request.json);
    final action = request.json['action'];
    final result = await _privileged(
      switch (action) {
        'component_plan' => python(runnerComponentInspector),
        'panel_plan' => python(runnerPanelInspector),
        'incident_report' => python(runnerIncidentInspector),
        _ => _rpcDispatchCommand,
      },
      jsonEncode(
        action == 'panel_verify'
            ? {...request.json, 'action': 'panel_access'}
            : request.json,
      ),
      cancellation,
      sudoPassword: sudoPassword,
    );
    final Map<String, dynamic> json;
    final RunnerResponse response;
    try {
      json = decodeRunnerObject(result.output);
      response = RunnerResponse.fromJson(json);
    } catch (_) {
      throw const RunnerFailure(RunnerIssue.invalidResponse);
    }
    if (action != 'panel_verify') return response;
    return confirmPanelVerify(
      json,
      request.id,
      (access) => SshPanelApi(executor.client, access, cancellation).verify(),
    );
  }

  static String emergencyResetSource({
    String stateDir = '/var/lib/tunhub-runner',
    String unitName = 'tunhub-runner.service',
  }) =>
      "import sqlite3, subprocess, sys, json, os, glob, tempfile\n"
      "s = ${jsonEncode(stateDir)}\n"
      "u = ${jsonEncode(unitName)}\n"
      "try:\n"
      "    subprocess.run(['/usr/bin/systemctl', 'stop', u], check=False, timeout=30)\n"
      "except Exception:\n"
      "    pass\n"
      "try:\n"
      "    db = sqlite3.connect(s + '/jobs.sqlite')\n"
      "    db.execute(\"UPDATE jobs SET status='cancelled', cancel=1 WHERE status IN ('planned','running')\")\n"
      "    db.commit()\n"
      "    db.close()\n"
      "except Exception:\n"
      "    pass\n"
      "for p in glob.glob(s + '/connectivity-probes/*.json'):\n"
      "    try: os.unlink(p)\n"
      "    except Exception: pass\n"
      "for p in glob.glob(s + '/apt-*.started'):\n"
      "    try: os.unlink(p)\n"
      "    except Exception: pass\n"
      "for p in glob.glob(s + '/xray-upgrades/*/state.json'):\n"
      "    if os.path.islink(p):\n"
      "        continue\n"
      "    tmp = None\n"
      "    try:\n"
      "        with open(p, 'r', encoding='utf-8') as f:\n"
      "            data = json.loads(f.read())\n"
      "        if data.get('phase') not in ('committed', 'rolled_back', 'not_changed'):\n"
      "            data['phase'] = 'rolled_back'\n"
      "            data['code'] = 'cancelled'\n"
      "            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(p))\n"
      "            with os.fdopen(fd, 'w', encoding='utf-8') as tf:\n"
      "                tf.write(json.dumps(data))\n"
      "                tf.flush()\n"
      "                os.fsync(tf.fileno())\n"
      "            os.replace(tmp, p)\n"
      "            tmp = None\n"
      "    except Exception:\n"
      "        if tmp is not None:\n"
      "            try: os.unlink(tmp)\n"
      "            except Exception: pass\n"
      "try:\n"
      "    subprocess.run(['/usr/bin/systemctl', 'start', u], check=False, timeout=30)\n"
      "except Exception:\n"
      "    pass\n"
      "print('__TUNHUB_RUNNER_INPUT__', file=sys.stderr, flush=True)\n"
      "print(json.dumps({'version': 1, 'code': 'ok', 'alive': True, 'jobs': []}))";

  @override
  Future<void> emergencyReset(
    CancellationToken cancellation, {
    String? sudoPassword,
  }) async {
    await _privileged(
      python(emergencyResetSource()),
      '{}',
      cancellation,
      sudoPassword: sudoPassword,
    );
  }

  Future<RemoteCommandResult> _privileged(
    String command,
    String input,
    CancellationToken cancellation, {
    String? sudoPassword,
    Duration? timeout,
  }) async {
    var uid = _sessionUid;
    if (uid == null) {
      final result = await executor.execute('id -u', cancellation, limit: 128);
      if (!result.succeeded ||
          !RegExp(r'^[0-9]+$').hasMatch(result.output.trim())) {
        throw const SshFailure(SshIssue.commandFailed);
      }
      uid = result.output.trim();
      _sessionUid = uid;
    }
    final root = uid == '0';
    if (!root && !validSudoPassword(sudoPassword)) {
      throw const SshFailure(SshIssue.invalidSudoPassword);
    }
    final secret = !root && sudoPassword?.isNotEmpty == true
        ? sudoPassword
        : null;
    final result = await executor.execute(
      root
          ? command
          : PrivilegeRunner.command(command, withPassword: secret != null),
      cancellation,
      sudoPassword: secret,
      input: Uint8List.fromList(utf8.encode(input)),
      inputPrompt: '__TUNHUB_RUNNER_INPUT__',
      timeout: timeout,
      limit: 4 * 1024 * 1024,
    );
    if (!result.succeeded && !result.inputSent) {
      if (root) throw const RunnerFailure(RunnerIssue.unavailable);
      throw SshFailure(switch (sudoFailureStatus(result)) {
        PrivilegeStatus.passwordRequired => SshIssue.sudoPasswordRequired,
        PrivilegeStatus.authenticationFailed =>
          SshIssue.sudoAuthenticationFailed,
        PrivilegeStatus.terminalRequired => SshIssue.sudoTerminalRequired,
        PrivilegeStatus.unavailable => SshIssue.sudoUnavailable,
        _ => SshIssue.sudoDenied,
      });
    }
    return result;
  }
}

/// This device's own check of a `panel_verify` answer [json] for [id]: a
/// managed panel is logged into through [verify]. A failed check is a
/// panel that is not verified, with its code in `panelIssue`, and never an
/// `ok` that hides why (RU 2026-12-01: a VLESS inbound stayed unsent while
/// the panel check failed without a word).
Future<RunnerResponse> confirmPanelVerify(
  Map<String, dynamic> json,
  String? id,
  Future<void> Function(PanelAccess access) verify,
) async {
  final response = RunnerResponse.fromJson(json);
  if (response.code != 'ok') return response;
  RunnerResponse verdict(bool verified, [String? issue]) =>
      RunnerResponse.fromJson({
        ...json,
        'panelVerified': verified,
        'panelIssue': issue,
      });
  final access = response.panelAccess;
  if (access == null || access.id != id) return verdict(false);
  if (!access.managed) return verdict(response.panelVerified);
  try {
    await verify(access);
  } on PanelVerifyFailure catch (e) {
    return verdict(false, e.code);
  }
  return verdict(true);
}
