// Обновление целиком на заглушках: список с основного адреса и с резервного хранилища, откат, канал, загрузка с
// прогрессом и отменой, сверка размера, суммы и сертификата, разрешение на установку и итоги PackageInstaller.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:tayra_api/tayra_api.dart';
import 'package:tayra_vpn/src/log.dart';
import 'package:tayra_vpn/src/settings/local_settings.dart';
import 'package:tayra_vpn/src/update/release_list.dart';
import 'package:tayra_vpn/src/update/update_config.dart';
import 'package:tayra_vpn/src/update/update_controller.dart';
import 'package:tayra_vpn/src/update/update_platform.dart';

import 'harness.dart';

const _mirror = 'https://mirror.example.org/tayra';

/// Хранилище-заглушка: путь → ответ; хосты из [down] «не отвечают».
class _Storage {
  final files = <String, List<int>>{
    'dl.tayravpn.com/android/versions.json': releaseFixture('valid.json'),
    for (final p in ['s', 'b'])
      for (final abi in ['arm64-v8a', 'armeabi-v7a', 'x86_64'])
        'dl.tayravpn.com/android/tayra-${p == 's' ? '1.2.0-5' : '1.3.0-7'}-$abi.apk':
            releaseFixture('$p-$abi.bin'),
  };
  final down = <String>{};
  final seen = <String>[];

  /// Хосты, которые отвечают на Range (206); остальные отдают файл целиком (200).
  final ranges = <String>{};

  /// Хост → после стольких байт тело зависает (нет данных — тайм-аут простоя).
  final stallAfter = <String, int>{};

  /// Заголовки Range запросов: «хост путь bytes=…».
  final rangeRequests = <String>[];

  /// Отдаётся по кускам [chunk] байт; [gate] — ждать перед вторым куском (отмена посреди загрузки).
  int chunk = 8;
  Completer<void>? gate;

  void mirrorAll() => copyTo('mirror.example.org/tayra');

  /// Те же файлы по тем же путям под [prefix] (резервное хранилище или копия панели `host/dl`).
  void copyTo(String prefix) {
    for (final k
        in files.keys.where((k) => k.startsWith('dl.tayravpn.com/')).toList()) {
      files[k.replaceFirst('dl.tayravpn.com', prefix)] = files[k]!;
    }
  }

  http.Client client() => MockClient.streaming((req, _) async {
    final key = '${req.url.host}${req.url.path}';
    seen.add(key);
    if (down.contains(req.url.host)) {
      throw http.ClientException('Connection refused', req.url);
    }
    final full = files[key];
    if (full == null) return http.StreamedResponse(Stream.value([]), 404);
    final range = req.headers['Range'];
    if (range != null) rangeRequests.add('$key $range');
    var start = 0;
    if (range != null && ranges.contains(req.url.host)) {
      start = int.parse(RegExp(r'^bytes=(\d+)-$').firstMatch(range)!.group(1)!);
    }
    final body = full.sublist(start);
    final stall = stallAfter[req.url.host];
    Stream<List<int>> parts() async* {
      for (var i = 0; i < body.length; i += chunk) {
        if (i > 0 && gate != null) await gate!.future;
        // «Зависание»: пауза дольше простоя приложения (настоящий сервер просто не шлёт байты).
        if (stall != null && i >= stall) {
          await Future<void>.delayed(const Duration(milliseconds: 400));
        }
        yield body.sublist(
          i,
          i + chunk > body.length ? body.length : i + chunk,
        );
      }
    }

    if (start > 0) {
      return http.StreamedResponse(
        parts(),
        206,
        contentLength: body.length,
        headers: {
          'content-range': 'bytes $start-${full.length - 1}/${full.length}',
        },
      );
    }
    return http.StreamedResponse(parts(), 200, contentLength: body.length);
  });
}

class _Rig {
  _Rig(
    this.u,
    this.storage,
    this.platform,
    this.store,
    this.log,
    this.settings,
  );

  final UpdateController u;
  final _Storage storage;
  final FakeUpdatePlatform platform;
  final MemoryUpdateStore store;
  final AppLog log;
  final LocalSettingsStore settings;

  String get logText => log.entries.map((e) => e.message).join('\n');
}

/// Адреса панели для копии обновлений (как `EndpointPool.ranked`).
List<EndpointCandidate> _panels(List<String> hosts) => [
  for (final (i, h) in hosts.indexed)
    EndpointCandidate(Uri.parse('https://$h'), i + 1, hosts.length, i > 0),
];

Future<_Rig> _rig({
  bool mirror = false,
  int installed = 1,
  String channel = 'stable',
  String auto = 'true',
  List<String> panels = const [],
  Duration idle = const Duration(seconds: 30),
  bool vpnOn = false,
  String reconnect = 'true',
  String pubkeys = testReleaseKey,
  String list = 'valid.json',
  _Storage? direct,
}) async {
  final log = AppLog();
  final storage = _Storage();
  storage.files['dl.tayravpn.com/android/versions.json'] = releaseFixture(list);
  final dir = await Directory.systemTemp.createTemp('tayra-update-');
  addTearDown(() => dir.delete(recursive: true));
  final platform = FakeUpdatePlatform(dir.path)..versionName = '1.2.0';
  final store = MemoryUpdateStore();
  final settings = await LocalSettingsStore.open(
    MemorySettingsBackend({
      'update_channel': channel,
      'update_auto_check': auto,
      'update_reconnect_vpn': reconnect,
    }),
    localSettingSpecs,
    log,
  );
  final parsed = UpdateConfig.parse(
    pubkeys: pubkeys,
    mirror: mirror ? _mirror : '',
    log: log,
  );
  final u = UpdateController(
    // Простой — короче, чем позволяет параметр сборки (от 5 с): тест не ждёт.
    config: UpdateConfig(
      keys: parsed.keys,
      mirror: parsed.mirror,
      idleTimeout: idle,
    ),
    client: storage.client(),
    panelAddresses: () => _panels(panels),
    timeout: const Duration(seconds: 5),
    userAgent: 'TayraAndroid/0.1.0 (1)',
    store: store,
    platform: platform,
    settings: settings,
    log: log,
    installedBuild: installed,
    vpnOn: () => vpnOn,
    // Запасной путь мимо VPN: то же хранилище «через сеть под туннелем», только пока VPN поднят (как в main.dart).
    direct: direct == null
        ? null
        : DirectRoute(client: direct.client(), active: () => vpnOn),
    now: () => DateTime.utc(2026, 11, 1),
  );
  addTearDown(u.dispose);
  return _Rig(u, storage, platform, store, log, settings);
}

void main() {
  group('direct network for the version list', () {
    test(
      'no source answers through the vpn: the same sources go directly',
      () async {
        final direct = _Storage();
        final r = await _rig(vpnOn: true, direct: direct);
        r.storage.down.add('dl.tayravpn.com');
        await r.u.start();
        expect(r.u.phase, UpdatePhase.available);
        expect(direct.seen, ['dl.tayravpn.com/android/versions.json']);
        expect(
          r.logText,
          contains(
            'update: through the vpn none answered; trying the direct network',
          ),
        );
        expect(
          r.logText,
          contains(
            'update: direct network: version list 2 accepted from the primary',
          ),
        );
      },
    );

    test('the vpn is off: no direct attempt', () async {
      final direct = _Storage();
      final r = await _rig(direct: direct);
      r.storage.down.add('dl.tayravpn.com');
      await r.u.start();
      expect(r.u.error?.code, UpdateCodes.listUnavailable);
      expect(direct.seen, isEmpty);
    });

    test('a source answered through the vpn: no direct attempt', () async {
      final direct = _Storage();
      final r = await _rig(vpnOn: true, direct: direct);
      r.storage.files.remove('dl.tayravpn.com/android/versions.json');
      await r.u.start();
      expect(r.u.error?.code, UpdateCodes.listUnavailable);
      expect(direct.seen, isEmpty);
    });

    test('nothing answers directly either: the error stays', () async {
      final direct = _Storage()..down.add('dl.tayravpn.com');
      final r = await _rig(vpnOn: true, direct: direct);
      r.storage.down.add('dl.tayravpn.com');
      await r.u.start();
      expect(r.u.error?.code, UpdateCodes.listUnavailable);
      expect(
        r.logText,
        contains(
          'update: direct network: no source gave a valid list either: the error stays',
        ),
      );
    });
  });

  test('start checks at once: stable 1.2.0 for arm64-v8a is offered, the sequence is saved', () async {
    final r = await _rig();
    await r.u.start();
    expect(r.u.phase, UpdatePhase.available);
    expect(r.u.offered, isTrue);
    expect(r.u.release!.version, '1.2.0');
    expect(r.u.file!.abi, 'arm64-v8a');
    expect(r.store.seq, 2);
    expect(r.store.checked, DateTime.utc(2026, 11, 1));
    expect(
      r.logText,
      contains(
        'version list 2 accepted from the primary (key dbb6cb6a5e81ba5b',
      ),
    );
  });

  test(
    'automatic checks off — nothing at start, the button still checks',
    () async {
      final r = await _rig(auto: 'false');
      await r.u.start();
      expect(r.u.phase, UpdatePhase.idle);
      expect(r.storage.seen, isEmpty);
      expect(r.logText, contains('automatic checks are off'));
      await r.u.check();
      expect(r.u.phase, UpdatePhase.available);
    },
  );

  test('beta channel takes 1.3.0; changing the channel checks again', () async {
    final r = await _rig();
    await r.u.start();
    expect(r.u.release!.version, '1.2.0');
    await r.settings.set('update_channel', 'beta');
    await pumpEventQueue();
    expect(r.u.release!.version, '1.3.0');
    expect(r.logText, contains('channel is now beta: checking again'));
  });

  test('installed build is not older — up to date', () async {
    final r = await _rig(installed: 5);
    await r.u.check();
    expect(r.u.phase, UpdatePhase.upToDate);
    expect(r.u.offered, isFalse);
  });

  test('primary down: the mirror is used and logged; no mirror — update_list_unavailable', () async {
    final r = await _rig(mirror: true);
    r.storage
      ..mirrorAll()
      ..down.add('dl.tayravpn.com');
    await r.u.check();
    expect(r.u.phase, UpdatePhase.available);
    expect(
      r.logText,
      contains(
        'the version list from the primary is not accepted (update_list_unavailable',
      ),
    );
    expect(r.logText, contains('trying the mirror'));
    expect(r.logText, contains('accepted from the mirror'));
    // Адрес резервного хранилища в журнал не пишется.
    expect(r.logText, isNot(contains('mirror.example.org')));

    final r2 = await _rig();
    r2.storage.down.add('dl.tayravpn.com');
    await r2.u.check();
    expect(r2.u.phase, UpdatePhase.idle);
    expect(r2.u.error!.code, UpdateCodes.listUnavailable);
    expect(
      r2.logText,
      contains(
        'only the primary can be asked: no mirror (RELEASE_MIRROR_URL not set in this build) and no panel addresses',
      ),
    );
    expect(r2.logText, contains('the vpn is not affected'));
  });

  test('a tampered list on the primary: the mirror is tried; both bad — the signature error is shown', () async {
    final r = await _rig(mirror: true);
    r.storage.mirrorAll();
    r.storage.files['dl.tayravpn.com/android/versions.json'] = releaseFixture(
      'tampered.json',
    );
    await r.u.check();
    expect(r.u.phase, UpdatePhase.available);
    expect(
      r.logText,
      contains(
        'from the primary is not accepted (update_list_signature_invalid',
      ),
    );

    final r2 = await _rig(mirror: true);
    r2.storage.files['dl.tayravpn.com/android/versions.json'] = releaseFixture(
      'tampered.json',
    );
    await r2.u.check();
    expect(r2.u.error!.code, UpdateCodes.listSignatureInvalid);
  });

  test('rollback: a list older than the saved sequence is rejected and nothing is offered', () async {
    final r = await _rig();
    r.store.seq = 3;
    await r.u.check();
    expect(r.u.error!.code, UpdateCodes.listRollback);
    expect(r.u.offered, isFalse);
    expect(r.store.seq, 3);
  });

  test('download with progress, checks, install permission, install session and its results', () async {
    final r = await _rig();
    // start: проверка и подписка на итоги установки.
    await r.u.start();
    final progress = <int>[];
    r.u.addListener(() {
      if (r.u.phase == UpdatePhase.downloading) progress.add(r.u.received);
    });
    await r.u.download();
    expect(r.u.phase, UpdatePhase.ready, reason: '${r.u.error}');
    expect(r.u.deliveryFailed, isFalse);
    expect(progress, containsAllInOrder([8, 16, 24]));
    final files = Directory(r.platform.dir).listSync();
    expect(files.single.path, endsWith('tayra-1.2.0-5-arm64-v8a.apk'));

    r.platform.canInstall = false;
    await r.u.install();
    expect(r.u.needsPermission, isTrue);
    expect(r.platform.installed, isEmpty);
    await r.u.openInstallSettings();
    expect(r.platform.settingsOpened, 1);
    r.platform.canInstall = true;
    await r.u.recheckPermission();
    expect(r.u.needsPermission, isFalse);

    await r.u.install();
    expect(r.u.phase, UpdatePhase.installing);
    expect(r.platform.installed.single, files.single.path);
    r.platform.results.add(
      const InstallOutcome(1, 'pending_user_action', null),
    );
    await pumpEventQueue();
    expect(r.u.phase, UpdatePhase.installing);
    // Пользователь отменил окно подтверждения: файл остаётся, «Установить» снова доступно.
    r.platform.results.add(
      const InstallOutcome(
        1,
        UpdateCodes.installAborted,
        'INSTALL_FAILED_ABORTED',
      ),
    );
    await pumpEventQueue();
    expect(r.u.phase, UpdatePhase.ready);
    expect(r.u.error!.code, UpdateCodes.installAborted);
    await r.u.install();
    // Android не принял файл: он удаляется, выпуск остаётся предложенным.
    r.platform.results.add(
      const InstallOutcome(2, UpdateCodes.installConflict, null),
    );
    await pumpEventQueue();
    expect(r.u.phase, UpdatePhase.available);
    expect(r.u.error!.code, UpdateCodes.installConflict);
    // Удаление идёт в фоне (unawaited) настоящим вводом-выводом: на диске Windows оно может не успеть за
    // pumpEventQueue — ждём до 2 с.
    final rejected = File(files.single.path);
    for (var i = 0; i < 100 && rejected.existsSync(); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    expect(rejected.existsSync(), isFalse);
    // Незнакомый код установщика — общий update_install_failed.
    await r.u.download();
    await r.u.install();
    r.platform.results.add(const InstallOutcome(3, 'something_new', null));
    await pumpEventQueue();
    expect(r.u.error!.code, UpdateCodes.installFailed);
  });

  test('wrong size, wrong hash and a foreign certificate: the file is deleted, an error with a code', () async {
    const apk = 'dl.tayravpn.com/android/tayra-1.2.0-5-arm64-v8a.apk';
    for (final (bytes, code) in [
      (releaseFixture('s-x86_64.bin'), UpdateCodes.sizeMismatch),
      ([...releaseFixture('s-arm64-v8a.bin'), 0], UpdateCodes.sizeMismatch),
      // Тот же размер, другие байты (APK 1.3.0).
      (releaseFixture('b-arm64-v8a.bin'), UpdateCodes.hashMismatch),
    ]) {
      final r = await _rig();
      await r.u.check();
      r.storage.files[apk] = bytes;
      await r.u.download();
      expect(r.u.phase, UpdatePhase.available);
      expect(r.u.error!.code, code);
      expect(Directory(r.platform.dir).listSync(), isEmpty);
    }
    final r = await _rig();
    await r.u.check();
    r.platform.apkCerts = ['ff' * 32];
    await r.u.download();
    expect(r.u.error!.code, UpdateCodes.certMismatch);
    expect(Directory(r.platform.dir).listSync(), isEmpty);
  });

  test(
    'the APK from the mirror when the list address does not answer',
    () async {
      final r = await _rig(mirror: true);
      await r.u.check();
      r.storage
        ..mirrorAll()
        ..down.add('dl.tayravpn.com');
      await r.u.download();
      expect(r.u.phase, UpdatePhase.ready);
      expect(
        r.logText,
        contains(
          'the APK from the list address failed (update_download_failed',
        ),
      );
      expect(
        r.storage.seen.last,
        'mirror.example.org/tayra/android/tayra-1.2.0-5-arm64-v8a.apk',
      );
    },
  );

  test('primary and mirror down: the list and the APK from the panel copy, the next panel address after a failed one', () async {
    final r = await _rig(
      mirror: true,
      panels: ['app.example.net', 'app.example.org'],
    );
    r.storage
      ..copyTo('app.example.org/dl')
      ..down.addAll(['dl.tayravpn.com', 'mirror.example.org']);
    await r.u.check();
    expect(r.u.phase, UpdatePhase.available, reason: '${r.u.error}');
    expect(
      r.storage.seen,
      containsAllInOrder([
        'dl.tayravpn.com/android/versions.json',
        'mirror.example.org/tayra/android/versions.json',
        'app.example.net/dl/android/versions.json',
        'app.example.org/dl/android/versions.json',
      ]),
    );
    expect(
      r.logText,
      contains(
        'the version list from the panel copy #1/2 (primary, build) is not accepted (update_list_unavailable: HTTP 404): '
        'trying the panel copy #2/2 (reserve, /v1/config)',
      ),
    );
    expect(
      r.logText,
      contains('accepted from the panel copy #2/2 (reserve, /v1/config)'),
    );
    await r.u.download();
    expect(r.u.phase, UpdatePhase.ready, reason: '${r.u.error}');
    expect(
      r.storage.seen.last,
      'app.example.org/dl/android/tayra-1.2.0-5-arm64-v8a.apk',
    );
    // Адреса панели и резервного хранилища в журнал не пишутся — только номер и откуда адрес.
    expect(r.logText, isNot(contains('example.org')));
    expect(r.logText, isNot(contains('app.example.net')));
  });

  test('the primary stalls in the middle: the next source resumes with Range, the screen says it is a reserve', () async {
    final r = await _rig(
      panels: ['app.example.net'],
      idle: const Duration(milliseconds: 100),
    );
    await r.u.check();
    r.storage
      ..copyTo('app.example.net/dl')
      ..stallAfter['dl.tayravpn.com'] = 16
      ..ranges.add('app.example.net');
    final reserve = <bool>[];
    r.u.addListener(() => reserve.add(r.u.fromReserve));
    await r.u.download();
    expect(r.u.phase, UpdatePhase.ready, reason: '${r.u.error}');
    expect(
      r.logText,
      contains('no data for 0 s (UPDATE_DOWNLOAD_IDLE_SECONDS)'),
    );
    expect(
      r.logText,
      contains('trying the panel copy #1/1 (primary, build) from byte 16'),
    );
    expect(r.storage.rangeRequests, [
      'app.example.net/dl/android/tayra-1.2.0-5-arm64-v8a.apk bytes=16-',
    ]);
    expect(r.logText, contains('continues the download from byte 16'));
    expect(reserve, contains(true));
    expect(r.u.fromReserve, isFalse);
  });

  test(
    'a source without Range support: the file starts again and still matches',
    () async {
      final r = await _rig(
        panels: ['app.example.net'],
        idle: const Duration(milliseconds: 100),
      );
      await r.u.check();
      r.storage
        ..copyTo('app.example.net/dl')
        ..stallAfter['dl.tayravpn.com'] = 8;
      await r.u.download();
      expect(r.u.phase, UpdatePhase.ready, reason: '${r.u.error}');
      expect(
        r.logText,
        contains('does not resume downloads: starting the file again'),
      );
    },
  );

  test(
    'every source fails: the partial file is deleted, update_download_failed',
    () async {
      final r = await _rig(
        panels: ['app.example.net'],
        idle: const Duration(milliseconds: 100),
      );
      await r.u.check();
      r.storage.stallAfter['dl.tayravpn.com'] = 8;
      await r.u.download();
      expect(r.u.phase, UpdatePhase.available);
      expect(r.u.error!.code, UpdateCodes.downloadFailed);
      expect(r.logText, contains('HTTP 404): no more sources'));
      expect(Directory(r.platform.dir).listSync(), isEmpty);
      // Ни один источник не дал файл — экран обновления предлагает APK в Telegram-боте; ABI для ссылки — файла.
      expect(r.u.deliveryFailed, isTrue);
      expect(await r.u.botAbi(), 'arm64-v8a');
      expect(
        r.logText,
        contains(
          'the APK did not come from any source: the update screen offers the APK in the Telegram bot',
        ),
      );
    },
  );

  test('UPDATE_DOWNLOAD_IDLE_SECONDS: 30 s by default, 5..600', () {
    final log = AppLog();
    expect(
      UpdateConfig.parse(
        pubkeys: testReleaseKey,
        mirror: '',
        log: log,
      ).idleTimeout,
      const Duration(seconds: 30),
    );
    expect(
      log.entries.map((e) => e.message).join('\n'),
      contains('download_idle=30s (default)'),
    );
    expect(
      UpdateConfig.parse(
        pubkeys: testReleaseKey,
        mirror: '',
        idleSeconds: '90',
        log: log,
      ).idleTimeout,
      const Duration(seconds: 90),
    );
    for (final bad in ['4', '601', 'x']) {
      expect(
        () => UpdateConfig.parse(
          pubkeys: testReleaseKey,
          mirror: '',
          idleSeconds: bad,
          log: log,
        ),
        throwsFormatException,
      );
    }
    expect(
      UpdateConfig.panelFileOf(
        Uri.parse('https://app.example.net'),
        Uri.parse(
          'https://dl.tayravpn.com/android/tayra-1.2.0-5-arm64-v8a.apk',
        ),
      ).toString(),
      'https://app.example.net/dl/android/tayra-1.2.0-5-arm64-v8a.apk',
    );
    expect(
      UpdateConfig.panelList(Uri.parse('https://app.example.net')).toString(),
      'https://app.example.net/dl/android/versions.json',
    );
  });

  test('cancel in the middle: the partial file is deleted, the update stays offered', () async {
    final r = await _rig();
    await r.u.check();
    r.storage.gate = Completer<void>();
    final done = r.u.download();
    while (r.u.received == 0) {
      await Future<void>.delayed(Duration.zero);
    }
    expect(r.u.phase, UpdatePhase.downloading);
    r.u.cancel();
    r.storage.gate!.complete();
    await done;
    expect(r.u.phase, UpdatePhase.available);
    expect(r.u.error, isNull);
    expect(r.logText, contains('download cancelled by the user'));
    expect(Directory(r.platform.dir).listSync(), isEmpty);
  });

  test(
    'a device ABI without a file — update_abi_unavailable, nothing offered',
    () async {
      final r = await _rig();
      r.platform.abis = ['x86'];
      await r.u.check();
      expect(r.u.error!.code, UpdateCodes.abiUnavailable);
      expect(r.u.offered, isFalse);
    },
  );

  test('a build without keys does nothing', () async {
    final log = AppLog();
    final settings = await LocalSettingsStore.open(
      MemorySettingsBackend(),
      localSettingSpecs,
      log,
    );
    final storage = _Storage();
    final u = UpdateController(
      config: UpdateConfig.parse(pubkeys: '', mirror: '', log: log),
      client: storage.client(),
      timeout: const Duration(seconds: 5),
      userAgent: 'x',
      store: MemoryUpdateStore(),
      platform: FakeUpdatePlatform(Directory.systemTemp.path),
      settings: settings,
      log: log,
      installedBuild: 1,
      vpnOn: () => false,
    );
    await u.start();
    await u.check();
    expect(u.phase, UpdatePhase.off);
    expect(storage.seen, isEmpty);
    expect(
      jsonEncode(log.entries.map((e) => e.message).toList()),
      contains('updates are off in this build'),
    );
  });

  group('vpn after the update', () {
    for (final (on, setting, want) in [
      (true, 'true', true),
      (true, 'false', false),
      (false, 'true', false),
    ]) {
      test('vpn ${on ? 'on' : 'off'}, update_reconnect_vpn=$setting: reconnect $want', () async {
        final r = await _rig(vpnOn: on, reconnect: setting);
        await r.u.start();
        await r.u.download();
        await r.u.install();
        expect(r.u.phase, UpdatePhase.installing);
        expect(r.platform.reconnects, [want]);
        expect(
          r.logText,
          contains(
            'update: the vpn is ${on ? 'on' : 'off'} before the install, update_reconnect_vpn=$setting: '
            '${want ? 'it reconnects after the update' : 'it stays off after the update'}',
          ),
        );
      });
    }
  });

  group('release notes', () {
    test(
      'the interface language, a fallback to en with one log line',
      () async {
        final r = await _rig(pubkeys: testNotesKey, list: 'notes.json');
        await r.u.start();
        expect(r.u.notesFor('ru')!.text, startsWith('Плашка обновления'));
        expect(r.u.notesFor('en')!.lang, 'en');
        expect(r.u.notesFor('de')!.lang, 'en');
        r.u.notesFor('de');
        expect(
          RegExp('have no de text: showing en').allMatches(r.logText).length,
          1,
        );
        expect(r.logText, isNot(contains('have no ru text')));
      },
    );

    test('no notes: only the version, said once in the log', () async {
      final r = await _rig();
      await r.u.start();
      expect(r.u.notesFor('ru'), isNull);
      r.u.notesFor('ru');
      expect(
        RegExp(r'1\.2\.0 \(5\) has no release notes: only the version is shown')
            .allMatches(r.logText)
            .length,
        1,
      );
    });
  });
}
