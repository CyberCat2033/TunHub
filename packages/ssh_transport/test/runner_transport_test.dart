import 'dart:convert';
import 'dart:io';

import 'package:dartssh2/dartssh2.dart';
import 'package:tunhub_domain/tunhub_domain.dart';
import 'package:tunhub_ssh_transport/src/command_executor.dart';
import 'package:tunhub_ssh_transport/src/panel_api.dart';
import 'package:tunhub_ssh_transport/src/runner_bundle.g.dart';
import 'package:tunhub_ssh_transport/src/runner_transport.dart';
import 'package:test/test.dart';

void main() {
  test('upgrade requests the app sends pass the runner contract', () {
    // The confirmation was declared with its fields but missing from the
    // action enum: the server rejected every confirmation as invalid and
    // rolled each successful upgrade back after the window.
    expect(
      RunnerRequest.componentUpgradeConfirm('a' * 32).json['action'],
      'component_upgrade_confirm',
    );
    expect(
      RunnerRequest.componentUpgradeCheck('xray').json['action'],
      'component_upgrade_check',
    );
  });

  test(
    'runner install payload formats valid JSON containing bundle and fingerprint',
    () {
      const fingerprint = 'test-runner-fingerprint-12345';
      final payload =
          '{"fingerprint":${jsonEncode(fingerprint)},"bundle":$runnerBundle}';

      final decoded = jsonDecode(payload) as Map<String, dynamic>;
      expect(decoded['fingerprint'], equals(fingerprint));
      expect(decoded['bundle'], isA<Map<String, dynamic>>());

      final bundle = decoded['bundle'] as Map<String, dynamic>;
      expect(bundle['release'], equals(runnerRelease));
      expect(bundle['files'], isA<Map<String, dynamic>>());
      expect(bundle['hashes'], isA<Map<String, dynamic>>());
      expect((bundle['files'] as Map).keys, contains('tunhub-runner.service'));
    },
  );

  group('decodeRunnerObject sanitization and noise immunity', () {
    test('extracts clean JSON dictionary without noise', () {
      final res = decodeRunnerObject('{"version":51,"code":"ok","alive":true}');
      expect(res['version'], 51);
      expect(res['code'], 'ok');
      expect(res['alive'], isTrue);
    });

    test('extracts JSON when preceded by pam_systemd error', () {
      const noisy =
          'pam_systemd(sshd:session): Failed to release session: Interrupted system call\n'
          '{"version":51,"code":"ok","alive":true,"jobs":[]}';
      final res = decodeRunnerObject(noisy);
      expect(res['code'], 'ok');
      expect(res['version'], 51);
    });

    test('extracts JSON when preceded by sudo password prompt', () {
      const noisy =
          '[sudo] password for user:\n'
          '{"version":51,"code":"ok","alive":false,"jobs":[]}';
      final res = decodeRunnerObject(noisy);
      expect(res['code'], 'ok');
      expect(res['alive'], isFalse);
    });

    test('extracts JSON when preceded by apt warnings and python warnings', () {
      const noisy =
          'Warning: apt-key is deprecated. Manage keyring files in trusted.gpg.d instead.\n'
          'sys:1: ResourceWarning: Implicitly cleaning up <HTTPError 404: Not Found>\n'
          '{"version":51,"code":"ok","alive":true,"jobs":[{"id":"job1","status":"running"}]}';
      final res = decodeRunnerObject(noisy);
      expect(res['code'], 'ok');
      expect(res['jobs'], hasLength(1));
    });

    test(
      'extracts JSON when noise surrounds it with curly braces and ANSI escapes',
      () {
        const noisy =
            '\x1B[0;32mSystem message: {warning: kernel tainted}\x1B[0m\r\n'
            '{"version":51,"code":"ok","alive":true}\r\n'
            'Connection to 127.0.0.1 closed by remote host.\n';
        final res = decodeRunnerObject(noisy);
        expect(res['code'], 'ok');
        expect(res['version'], 51);
      },
    );

    test('throws FormatException on entirely invalid garbage without json', () {
      expect(
        () => decodeRunnerObject('Fatal: kernel panic - not syncing'),
        throwsA(isA<FormatException>()),
      );
    });
  });

  group('panel_verify is confirmed by the device without hiding a failure', () {
    final id = 'e' * 32;
    Map<String, dynamic> answer({
      String code = 'ok',
      String? accessId,
      bool managed = true,
      bool verified = false,
    }) => {
      'version': 1,
      'code': code,
      'alive': true,
      'jobs': <Object?>[],
      'panelVerified': verified,
      'panelAccess': {
        'id': accessId ?? id,
        'port': 2053,
        'managed': managed,
        'username': managed ? 'tunhub' : 'admin',
        'password': 'A' * 43,
        'panelVersion': '3.7.0',
        'xrayVersion': '26.7.28',
      },
    };

    test('a failed managed check is unverified with its code', () async {
      for (final code in [
        'panel_auth_failed',
        'panel_login_limited',
        'panel_unreachable',
        'panel_not_ready',
      ]) {
        final response = await confirmPanelVerify(
          answer(),
          id,
          (_) async => throw PanelVerifyFailure(code),
        );
        expect(response.code, 'ok');
        expect(response.panelVerified, isFalse);
        expect(response.panelIssue, code);
      }
    });

    test('a confirmed managed panel is verified', () async {
      PanelAccess? checked;
      final response = await confirmPanelVerify(
        answer(),
        id,
        (access) async => checked = access,
      );
      expect(checked?.id, id);
      expect(response.panelVerified, isTrue);
      expect(response.panelIssue, isNull);
    });

    test('other access, runner refusals and unmanaged panels are not '
        'checked by the device', () async {
      var checks = 0;
      Future<void> verify(PanelAccess _) async => checks++;
      final other = await confirmPanelVerify(
        answer(accessId: 'f' * 32),
        id,
        verify,
      );
      expect(other.panelVerified, isFalse);
      final refused = await confirmPanelVerify(
        answer(code: 'panel_auth_failed'),
        id,
        verify,
      );
      expect(refused.code, 'panel_auth_failed');
      final unmanaged = await confirmPanelVerify(
        answer(managed: false, verified: true),
        id,
        verify,
      );
      expect(unmanaged.panelVerified, isTrue);
      expect(checks, 0);
    });

    test('a cancelled check is not turned into a result', () async {
      await expectLater(
        confirmPanelVerify(
          answer(),
          id,
          (_) async => throw const SshFailure(SshIssue.cancelled),
        ),
        throwsA(isA<SshFailure>()),
      );
    });
  });

  group('rpcDispatchSource version selection', () {
    test('defaults to systemd unit path before falling back to newest dir', () {
      final script = SshRunnerTransport.rpcDispatchSource();
      expect(script, contains('/etc/systemd/system/tunhub-runner.service'));
      expect(script, contains('ExecStart='));
      expect(script, contains('/usr/local/lib/tunhub-runner'));
    });

    test(
      'prefers ExecStart version from unit file and falls back when missing',
      () async {
        if (!Platform.isLinux) return;
        final temp = await Directory.systemTemp.createTemp('tunhub_rpc_test_');
        addTearDown(() => temp.delete(recursive: true));
        final base = Directory('${temp.path}/tunhub-runner');
        final v1 = Directory('${base.path}/v1')..createSync(recursive: true);
        final v2 = Directory('${base.path}/v2')..createSync(recursive: true);
        File('${v1.path}/runner.py').writeAsStringSync(
          'import sys\nprint("v1:" + ",".join(sys.argv[1:]))\n',
        );
        File('${v2.path}/runner.py').writeAsStringSync(
          'import sys\nprint("v2:" + ",".join(sys.argv[1:]))\n',
        );
        final unit = File('${temp.path}/tunhub-runner.service')
          ..writeAsStringSync(
            '[Service]\n'
            'ExecStart=/usr/bin/python3 -I ${v1.path}/runner.py daemon\n',
          );

        Future<ProcessResult> runScript(String unitPath) =>
            Process.run('/usr/bin/python3', [
              '-I',
              '-c',
              SshRunnerTransport.rpcDispatchSource(
                unitPath: unitPath,
                runnerBase: base.path,
              ),
            ]);

        final fromUnit = await runScript(unit.path);
        expect(fromUnit.exitCode, 0, reason: '${fromUnit.stderr}');
        expect((fromUnit.stdout as String).trim(), 'v1:rpc');

        final missingUnit = await runScript('${temp.path}/missing.service');
        expect(missingUnit.exitCode, 0, reason: '${missingUnit.stderr}');
        expect((missingUnit.stdout as String).trim(), 'v2:rpc');

        unit.writeAsStringSync(
          '[Service]\n'
          'ExecStart=/usr/bin/python3 -I ${base.path}/v99/runner.py daemon\n',
        );
        final brokenUnitTarget = await runScript(unit.path);
        expect(
          brokenUnitTarget.exitCode,
          0,
          reason: '${brokenUnitTarget.stderr}',
        );
        expect((brokenUnitTarget.stdout as String).trim(), 'v2:rpc');
      },
    );
  });

  group('emergencyReset', () {
    test(
      'generated script stops and starts service with timeout and writes state.json atomically',
      () {
        final script = SshRunnerTransport.emergencyResetSource();
        final systemctlCalls = RegExp(
          r'subprocess\.run\([^\n]*systemctl[^\n]*\)',
        ).allMatches(script).map((m) => m.group(0)!).toList();
        expect(systemctlCalls, hasLength(2));
        for (final call in systemctlCalls) {
          expect(call, contains('timeout='));
        }
        expect(systemctlCalls.first, contains("'stop'"));
        expect(systemctlCalls.last, contains("'start'"));
        expect(
          script.indexOf("'stop'"),
          lessThan(script.indexOf('jobs.sqlite')),
        );
        expect(
          script.indexOf('os.replace(tmp, p)'),
          lessThan(script.indexOf("'start'")),
        );
        expect(script, contains('os.path.islink(p)'));
        expect(script, contains('tempfile.mkstemp(dir=os.path.dirname(p))'));
        expect(script, contains('os.fsync('));
        expect(script, contains('os.replace(tmp, p)'));
      },
    );

    test(
      'propagates SshFailure from _privileged instead of swallowing it',
      () async {
        final transport = SshRunnerTransport(
          SshCommandExecutor(_FailingSshClient(), const Duration(seconds: 5)),
        );
        await expectLater(
          transport.emergencyReset(CancellationToken()),
          throwsA(
            isA<SshFailure>().having(
              (e) => e.issue,
              'issue',
              SshIssue.disconnected,
            ),
          ),
        );
      },
    );
  });
}

final class _FailingSshClient implements SSHClient {
  @override
  Future<SSHSession> execute(
    String command, {
    SSHPtyConfig? pty,
    SSHX11Config? x11,
    Map<String, String>? environment,
  }) => Future.error(const SshFailure(SshIssue.disconnected));

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
