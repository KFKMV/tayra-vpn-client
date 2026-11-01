// Сверка скачанного APK до установки (VPN-system docs/16, «Что проверяет приложение»): сертификат подписи — тот, что в
// списке (`signing_cert_sha256`), и тот же, что у установленного приложения; пакет — наш; версия — та, что в списке, и
// новее установленной. Размер и SHA-256 сверяет загрузка (update_controller.dart). Чистый Dart: проверяют тесты.

import 'release_list.dart';

/// Что Android прочитал в APK и у установленного приложения (PackageManager, мост `UpdateHostApi.inspectApk`).
class ApkFacts {
  const ApkFacts({
    required this.packageName,
    required this.versionName,
    required this.versionCode,
    required this.certSha256,
    required this.installedPackage,
    required this.installedVersionCode,
    required this.installedCertSha256,
  });

  final String packageName;
  final String versionName;

  /// versionCode APK у Android (у APK по ABI — `1000 × номер ABI + N`, docs/04).
  final int versionCode;

  /// SHA-256 сертификатов подписи APK (`SigningInfo.apkContentsSigners`), hex в нижнем регистре.
  final List<String> certSha256;
  final String installedPackage;
  final int installedVersionCode;
  final List<String> installedCertSha256;
}

/// Сверяет APK с выпуском [e]; не совпало — [UpdateError] с кодом (`update_cert_mismatch`, `update_apk_invalid`).
void checkApk(ApkFacts f, ReleaseEntry e) {
  if (f.packageName != releasePackage || f.installedPackage != releasePackage) {
    throw UpdateError(
      UpdateCodes.apkInvalid,
      'the APK is for ${f.packageName}, the app is ${f.installedPackage}: expected $releasePackage',
    );
  }
  if (f.certSha256.length != 1 || f.certSha256.single != e.signingCertSha256) {
    throw UpdateError(
      UpdateCodes.certMismatch,
      f.certSha256.isEmpty
          ? 'Android read no signing certificate in the APK'
          : 'the APK is signed with ${f.certSha256.join(', ')}, the list has ${e.signingCertSha256}',
    );
  }
  final installed = f.installedCertSha256.toSet();
  if (installed.length != 1 || !installed.contains(e.signingCertSha256)) {
    throw UpdateError(
      UpdateCodes.certMismatch,
      'the installed app is signed with ${f.installedCertSha256.join(', ')}, the update with ${e.signingCertSha256}',
    );
  }
  if (f.versionName != e.version) {
    throw UpdateError(
      UpdateCodes.apkInvalid,
      'the APK is version ${f.versionName}, the list has ${e.version}',
    );
  }
  if (f.versionCode <= f.installedVersionCode) {
    throw UpdateError(
      UpdateCodes.apkInvalid,
      'the APK versionCode ${f.versionCode} is not above the installed ${f.installedVersionCode}',
    );
  }
}
