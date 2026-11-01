import 'dart:async';

import 'package:flutter/services.dart';

import '../log.dart';
import '../platform/platform_api.g.dart';
import 'apk_check.dart';
import 'release_list.dart';

/// Итог установки от PackageInstaller.
class InstallOutcome {
  const InstallOutcome(this.sessionId, this.code, this.message);

  final int sessionId;

  /// `success`, `pending_user_action` или код `update_install_*`.
  final String code;
  final String? message;
}

/// Что обновлению нужно от Android (мост `UpdateHostApi`, pigeons/platform_api.dart). В тестах — заглушка. Отказ —
/// [UpdateError] с кодом.
abstract interface class UpdatePlatform {
  /// ABI устройства, лучший первым.
  Future<List<String>> deviceAbis();

  /// Папка загрузок в кэше приложения.
  Future<String> updateDir();

  Future<ApkFacts> inspectApk(String path);

  Future<bool> canInstallPackages();

  Future<void> openInstallSettings();

  /// Номер сессии установки; итог — [installResults]. [reconnectVpn] — поднять VPN после установки (отметка
  /// обновления, PackageReplacedReceiver.kt).
  Future<int> installApk(String path, {required bool reconnectVpn});

  Stream<InstallOutcome> get installResults;
}

/// Android: мост Pigeon.
class AndroidUpdatePlatform implements UpdatePlatform, UpdateInstallListener {
  AndroidUpdatePlatform(this._log) {
    UpdateInstallListener.setUp(this);
  }

  final AppLog _log;
  final _api = UpdateHostApi();
  final _results = StreamController<InstallOutcome>.broadcast();

  @override
  void onInstallResult(InstallResult result) => _results.add(
    InstallOutcome(result.sessionId, result.code, result.message),
  );

  @override
  Stream<InstallOutcome> get installResults => _results.stream;

  /// Отказ моста — [UpdateError]: код Kotlin (`update_*`), а сбой канала — [fallbackCode] (строка в журнале).
  Future<T> _call<T>(
    String what,
    String fallbackCode,
    Future<T> Function() f,
  ) async {
    try {
      return await f();
    } on PlatformException catch (e) {
      final code = e.code.startsWith('update_') ? e.code : fallbackCode;
      _log.error('update: $what failed (${e.code})', e.message);
      throw UpdateError(code, '$what: ${e.code} ${e.message ?? ''}'.trim());
    }
  }

  @override
  Future<List<String>> deviceAbis() =>
      _call('device ABIs', UpdateCodes.abiUnavailable, _api.deviceAbis);

  @override
  Future<String> updateDir() =>
      _call('update folder', UpdateCodes.storageFailed, _api.updateDir);

  @override
  Future<ApkFacts> inspectApk(String path) =>
      _call('APK check', UpdateCodes.apkInvalid, () async {
        final r = await _api.inspectApk(path);
        return ApkFacts(
          packageName: r.packageName,
          versionName: r.versionName,
          versionCode: r.versionCode,
          certSha256: r.certSha256,
          installedPackage: r.installedPackage,
          installedVersionCode: r.installedVersionCode,
          installedCertSha256: r.installedCertSha256,
        );
      });

  @override
  Future<bool> canInstallPackages() => _call(
    'install permission check',
    UpdateCodes.installFailed,
    _api.canInstallPackages,
  );

  @override
  Future<void> openInstallSettings() => _call(
    'install permission settings',
    UpdateCodes.settingsUnavailable,
    _api.openInstallSettings,
  );

  @override
  Future<int> installApk(String path, {required bool reconnectVpn}) => _call(
    'install',
    UpdateCodes.installFailed,
    () => _api.installApk(path, reconnectVpn),
  );
}
