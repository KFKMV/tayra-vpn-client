// «Лицензия» в настройках (GPL-3.0; docs/04-build-and-release.md, «Лицензии в приложении»): уведомление приложения и
// полный текст GPL-3.0; лицензии компонентов (движки, библиотеки Go, Dart и Flutter) — одной ссылкой над текстом, на
// стандартной странице Flutter: их уведомления MIT, BSD и Apache должны идти вместе с программой.
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../l10n/app_localizations.dart';
import '../licenses.dart';
import '../log.dart';
import '../version.dart';
import '../widgets/common.dart';

class LicenseScreen extends StatefulWidget {
  const LicenseScreen({super.key, required this.log, this.bundle});

  final AppLog log;

  /// Ресурсы приложения (тесты подменяют); null — rootBundle.
  final AssetBundle? bundle;

  @override
  State<LicenseScreen> createState() => _LicenseScreenState();
}

class _LicenseScreenState extends State<LicenseScreen> {
  late final Future<String?> _text = _load();

  /// Текст GPL-3.0 из ресурсов. Не прочитался — строка `error` в журнале и экран без текста: уведомление с названием
  /// лицензии остаётся, тот же текст есть в записи «Tayra VPN» на странице лицензий компонентов.
  Future<String?> _load() async {
    try {
      // Без кэша бандла: текст нужен только этому экрану, держать его в памяти после закрытия незачем.
      return await (widget.bundle ?? rootBundle).loadString(
        appLicenseAsset,
        cache: false,
      );
    } on Object catch (e, st) {
      widget.log.error('licenses: $appLicenseAsset is not readable', e, st);
      return null;
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(title: Text(l.settingsLicenses)),
      body: FutureBuilder<String?>(
        future: _text,
        builder: (context, snap) => ListView(
          padding: screenPadding(context, const EdgeInsets.all(16)),
          children: [
            Text(
              l.settingsLicensesDescription,
              style: theme.textTheme.titleMedium,
            ),
            const SizedBox(height: 8),
            Text(
              l.settingsLicensesLegalese,
              key: const Key('license-legalese'),
            ),
            const SizedBox(height: 8),
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: TextButton(
                key: const Key('component-licenses'),
                onPressed: () => showLicensePage(
                  context: context,
                  applicationName: l.appTitle,
                  applicationVersion: l.settingsVersion(
                    appVersionName,
                    appVersionCode,
                  ),
                  applicationLegalese: l.settingsLicensesLegalese,
                ),
                child: Text(l.settingsComponentLicenses),
              ),
            ),
            const SizedBox(height: 8),
            if (snap.connectionState != ConnectionState.done)
              const Center(child: CircularProgressIndicator())
            else if (snap.data != null)
              SelectableText(
                snap.data!,
                key: const Key('license-text'),
                style: theme.textTheme.bodySmall,
              ),
          ],
        ),
      ),
    );
  }
}
