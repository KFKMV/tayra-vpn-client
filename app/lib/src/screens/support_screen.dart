import 'dart:async';
import 'dart:io' show File;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:tayra_api/tayra_api.dart';

import '../../l10n/app_localizations.dart';
import '../account/account_controller.dart';
import '../app.dart';
import '../errors/error_text.dart';
import '../platform/platform.dart';
import '../settings/local_settings.dart';
import '../support/redact.dart';
import '../version.dart';
import '../vpn/vpn_controller.dart';
import '../widgets/common.dart';
import 'switch_log_screen.dart';

/// Поддержка (Ф1-12): контакт из `GET /v1/config` и журнал приложения — «Отправить в поддержку»
/// (`POST /v1/devices/{id}/diagnostics`, номер журнала `D-XXXXXX`) и «Поделиться файлом журнала». Перед выгрузкой
/// журнал очищается (support/redact.dart); что панель вычистила сама, пишется в журнал — шаблон что-то пропустил.
/// Здесь же «Хранить журнал» (`log_retention_days`, local_settings.dart): настройка журнала живёт рядом с его отправкой
/// (с 0.1.20; раньше — в «Настройках», решение владельца 30.10.2026).
class SupportScreen extends StatefulWidget {
  const SupportScreen({super.key, required this.services});

  final AppServices services;

  @override
  State<SupportScreen> createState() => _SupportScreenState();
}

class _SupportScreenState extends State<SupportScreen> {
  var _busy = false;
  String? _sent;
  var _trimmed = false;

  /// Сохранённый файл журнала (Windows, «Сохранить как»): строка «Журнал сохранён: <имя>» с кнопкой «Открыть папку» —
  /// до ухода с экрана или следующего сохранения. Раньше это было сообщение внизу на 8 с: владелец кнопки не увидел
  /// (полевой отчёт 0.9.3+25, 08.11.2026), и после закрытия сообщения открыть папку было нечем.
  String? _savedPath;

  AppServices get s => widget.services;
  AccountController get a => s.account;
  StreamSubscription<void>? _sub;

  @override
  void initState() {
    super.initState();
    _sub = s.settings.changes.listen((_) {
      if (mounted) setState(() {});
    });
  }

  @override
  void dispose() {
    unawaited(_sub?.cancel());
    super.dispose();
  }

  /// «Хранить журнал»: срок хранения журналов на устройстве (интерфейс, служба и ядро, переключения) — варианты из
  /// спецификации; «0» — «Не хранить» (по умолчанию).
  List<Widget> _retention(AppLocalizations l) {
    final current = s.settings.value(logRetentionDaysKey);
    final spec = localSettingSpecs.firstWhere(
      (x) => x.key == logRetentionDaysKey,
    );
    return [
      ListTile(
        contentPadding: EdgeInsets.zero,
        title: Text(l.settingsLogRetention),
        subtitle: Text(l.settingsLogRetentionDescription),
      ),
      for (final o in spec.options)
        ListTile(
          key: Key('$logRetentionDaysKey-$o'),
          contentPadding: EdgeInsets.zero,
          title: Text(
            o == logRetentionOff
                ? l.settingsLogRetentionOff
                : l.settingsLogRetentionDays(int.parse(o)),
          ),
          selected: current == o,
          trailing: current == o ? const Icon(Icons.check) : null,
          onTap: () => unawaited(s.settings.set(logRetentionDaysKey, o)),
        ),
    ];
  }

  /// Журнал для выгрузки: версия приложения, записи интерфейса, журнал переключений службы :vpn (VPN-system docs/19:
  /// уходит в диагностику для поддержки) и журнал службы и ядра (её файл) — всё очищено по шаблонам. Часть не
  /// получена — строка об этом в выгрузке.
  Future<Redacted> _log() async {
    List<String> switches;
    if (!s.platform.features.switchLog) {
      // Служба Windows журнала переключений пока не ведёт: строка об этом — в выгрузке, а не пустой раздел.
      switches = [
        'switch log: the ${s.platform.features.name} vpn service keeps none yet',
      ];
    } else {
      try {
        final l = AppLocalizations.of(context);
        switches = switchLogLines(
          await s.vpn.switchLog(),
          shown: (code) => vpnErrorText(l, code),
        );
      } on VpnCommandError catch (e) {
        s.log.warn('switch log is not available for the export: ${e.code}');
        switches = ['switch log is not available: ${e.code}'];
      }
    }
    List<String> service;
    try {
      service = await s.vpn.serviceLog(
        int.parse(s.settings.value(logRetentionDaysKey)),
      );
    } on VpnCommandError catch (e) {
      s.log.warn('vpn service log is not available for the export: ${e.code}');
      service = ['vpn service log is not available: ${e.code}'];
    }
    final text = [
      'Tayra VPN $appVersionName ($appVersionCode)',
      for (final e in s.log.entries) '$e',
      '--- vpn service switches (${switches.length}) ---',
      ...switches,
      '--- vpn service and core log (${service.length} lines) ---',
      ...service,
    ].join('\n');
    final r = redactLog(text);
    if (r.counts.isNotEmpty) {
      s.log.info('log redacted before export: ${r.counts}');
    }
    return r;
  }

  Future<void> _send() async {
    final device = a.device;
    if (device == null) return;
    setState(() => _busy = true);
    final clientVersion = '$appVersionName ($appVersionCode)';
    var text = (await _log()).text;
    if (!mounted) return;
    await runAction(context, () async {
      DiagnosticsSaved saved;
      try {
        saved = await a.guard(
          'POST /v1/devices/${device.id}/diagnostics',
          () => s.api.uploadDiagnostics(
            device.id,
            log: text,
            clientVersion: clientVersion,
          ),
        );
      } on ApiException catch (e) {
        final max = e.params['max_kb'];
        if (e.code != 'diagnostics_too_large' || max is! int) rethrow;
        // Больше DIAGNOSTICS_MAX_KB панели — последняя часть по целым строкам (так и сказано пользователю).
        s.log.warn('log is larger than $max KB: sending its most recent part');
        text = tailBytes(text, max * 1024 - 1024);
        _trimmed = true;
        saved = await a.guard(
          'POST /v1/devices/${device.id}/diagnostics',
          () => s.api.uploadDiagnostics(
            device.id,
            log: text,
            clientVersion: clientVersion,
          ),
        );
      }
      if (saved.redacted.isNotEmpty) {
        s.log.warn('the panel redacted the app log again: ${saved.redacted}');
      }
      s.log.info(
        'log sent: ${saved.code}, ${saved.bytes} bytes, request fulfilled ${saved.requestFulfilled}',
      );
      if (saved.requestFulfilled) a.me = await a.guard('GET /v1/me', s.api.me);
      if (mounted) setState(() => _sent = saved.code);
    });
    if (mounted) setState(() => _busy = false);
  }

  /// Android — окно «Поделиться»; Windows — окно «Сохранить как», затем строка на экране «Журнал сохранён: <имя>» с
  /// кнопкой «Открыть папку» ([_savedPath]).
  Future<void> _share() async {
    setState(() => _savedPath = null);
    final name = 'tayra-log-$appVersionCode.txt';
    final path = await runAction(
      context,
      () async => s.platform.shareTextFile(name, (await _log()).text),
    );
    if (path == null || !mounted) return;
    setState(() => _savedPath = path);
  }

  /// Папка сохранённого журнала — в Проводнике: адрес `file:` папки через [PlatformBridge.openExternal] (на Windows —
  /// url_launcher, ShellExecuteW «open» из процесса интерфейса). Не открылась — строка в журнале и текст ошибки.
  Future<void> _openFolder(String path) async {
    final folder = File(path).parent.uri;
    await runAction(context, () async {
      try {
        await s.platform.openExternal(folder);
        s.log.info('log folder opened');
      } on PlatformCommandError catch (e) {
        s.log.warn('log folder is not opened: ${e.code}');
        rethrow;
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final contact = a.config?.supportContact;
    final request = a.me?.diagnosticsRequest;
    return Scaffold(
      appBar: AppBar(title: Text(l.settingsSupport)),
      body: ListView(
        padding: screenPadding(context, const EdgeInsets.all(16)),
        children: [
          if (contact != null)
            ListTile(
              key: const Key('support-contact'),
              leading: const Icon(Icons.chat_outlined),
              title: Text(l.actionContactSupport),
              subtitle: Text(contact.text),
              onTap: () => runAction(
                context,
                () => s.platform.openExternal(contact.url),
              ),
            )
          else
            Text(
              l.supportContactNotSet,
              key: const Key('support-contact-not-set'),
            ),
          const Divider(),
          Text(
            l.supportLogTitle,
            style: Theme.of(context).textTheme.titleMedium,
          ),
          const SizedBox(height: 8),
          if (request != null) ...[
            NoticeCard(
              text: l.supportRequest(
                formatDateTime(context, request.requestedAt),
              ),
            ),
            const SizedBox(height: 8),
          ],
          Text(l.supportLogHint),
          const SizedBox(height: 12),
          if (a.device == null)
            Text(l.supportNoDevice)
          else
            FilledButton(
              key: const Key('send-log'),
              onPressed: _busy ? null : _send,
              child: Text(l.supportSendLog),
            ),
          if (_sent != null) ...[
            const SizedBox(height: 8),
            SelectableText(
              l.supportLogSent(_sent!),
              key: const Key('log-sent'),
            ),
            if (_trimmed) Text(l.supportLogTrimmed),
            Align(
              alignment: Alignment.centerLeft,
              child: TextButton(
                onPressed: () async {
                  await Clipboard.setData(ClipboardData(text: _sent!));
                  s.showMessage(l.actionCopied);
                },
                child: Text(l.actionCopy),
              ),
            ),
          ],
          const SizedBox(height: 8),
          OutlinedButton(
            key: const Key('share-log'),
            onPressed: _share,
            // Windows сохраняет файл, а не открывает «Поделиться» (PlatformBridge.shareTextFile).
            child: Text(
              s.platform.features.desktopShell
                  ? l.supportSaveLog
                  : l.supportShareLog,
            ),
          ),
          if (_savedPath case final path?) ...[
            const SizedBox(height: 8),
            Row(
              key: const Key('log-saved'),
              children: [
                Expanded(
                  child: Text(
                    l.supportLogSaved(path.split(RegExp(r'[\\/]')).last),
                  ),
                ),
                TextButton(
                  key: const Key('log-open-folder'),
                  onPressed: () => unawaited(_openFolder(path)),
                  child: Text(l.supportLogOpenFolder),
                ),
              ],
            ),
          ],
          const Divider(height: 32),
          ..._retention(l),
        ],
      ),
    );
  }
}
