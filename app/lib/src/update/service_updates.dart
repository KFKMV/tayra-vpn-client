// Обновление, которое делает служба (Windows, W4; docs/08-windows-architecture.md, «Обновление»): служба TayraVpn сама
// берёт и проверяет подписанный список windows/versions.json, скачивает установщик в свою папку, сверяет его и тихо
// запускает. Интерфейс только передаёт канал из настройки `update_channel` и показывает состояние (`update.state`);
// адресов, файлов и путей по каналу нет (contract/ipc). Чистый Dart без Flutter: разбор ответа проверяют тесты.

import 'release_list.dart';

/// Выпуск, который предлагает служба (без адреса: его интерфейс не использует).
class ServiceRelease {
  const ServiceRelease({
    required this.version,
    required this.versionCode,
    required this.published,
    required this.sizeBytes,
    required this.sha256,
    required this.authenticode,
    this.notes,
  });

  final String version;
  final int versionCode;
  final DateTime published;
  final int sizeBytes;
  final String sha256;

  /// `signed` или `unsigned` (до OV-сертификата — бета без подписи).
  final String authenticode;
  final Map<String, String>? notes;
}

/// Ответ `update.state` (и `update.check`, `update.install`, `update.cancel`).
class ServiceUpdateState {
  const ServiceUpdateState({
    required this.phase,
    required this.channel,
    required this.installedCode,
    required this.release,
    required this.received,
    required this.fromMirror,
    required this.error,
    required this.checkedAt,
    required this.authenticode,
  });

  /// `off`, `idle`, `checking`, `up_to_date`, `available`, `downloading`, `verifying`, `installing`.
  final String phase;
  final String channel;
  final int installedCode;
  final ServiceRelease? release;
  final int received;
  final bool fromMirror;

  /// Последний отказ службы (код `update_*` и причина); null — отказа не было.
  final UpdateError? error;

  /// Последняя удачная проверка; null — не проверялось.
  final DateTime? checkedAt;

  /// `required` (подписанная сборка) или `if_signed`.
  final String authenticode;

  static const phases = {
    'off',
    'idle',
    'checking',
    'up_to_date',
    'available',
    'downloading',
    'verifying',
    'installing',
  };
}

/// Команды обновления службы (PipeVpnBridge на Windows; в тестах — заглушка). Отказ — [UpdateError] с кодом службы
/// (`update_*`, `vpn_not_owner`, коды канала).
abstract interface class ServiceUpdates {
  Future<ServiceUpdateState> updateCheck(String channel);
  Future<ServiceUpdateState> updateInstall(String channel, int versionCode);
  Future<ServiceUpdateState> updateCancel();
  Future<ServiceUpdateState> updateState();
}

/// Ответ службы → [ServiceUpdateState]; не той формы — [FormatException] (вызывающий превращает её в код
/// `ipc_frame_invalid`).
ServiceUpdateState parseServiceUpdateState(Object? r) {
  if (r is! Map<String, Object?>) {
    throw const FormatException('update state is not an object');
  }
  final phase = r['phase'];
  if (phase is! String || !ServiceUpdateState.phases.contains(phase)) {
    throw FormatException('update state: phase $phase');
  }
  int integer(Map<String, Object?> m, String k) => switch (m[k]) {
    final int v => v,
    final v => throw FormatException('update state: $k $v is not an integer'),
  };
  String text(Map<String, Object?> m, String k) => switch (m[k]) {
    final String v => v,
    final v => throw FormatException('update state: $k $v is not a string'),
  };
  ServiceRelease? release;
  final rel = r['release'];
  if (rel is Map<String, Object?>) {
    final published = DateTime.tryParse(text(rel, 'published'));
    if (published == null) {
      throw FormatException('update state: published ${rel['published']}');
    }
    Map<String, String>? notes;
    if (rel['notes'] case final Map<String, Object?> n) {
      notes = {
        for (final e in n.entries)
          e.key: switch (e.value) {
            final String t => t,
            final v => throw FormatException('update state: notes.${e.key} $v'),
          },
      };
    }
    release = ServiceRelease(
      version: text(rel, 'version'),
      versionCode: integer(rel, 'version_code'),
      published: published,
      sizeBytes: integer(rel, 'size_bytes'),
      sha256: text(rel, 'sha256'),
      authenticode: text(rel, 'authenticode'),
      notes: notes,
    );
  } else if (rel != null) {
    throw const FormatException('update state: release is not an object');
  }
  UpdateError? error;
  if (r['error'] case final Map<String, Object?> e) {
    error = UpdateError(text(e, 'code'), text(e, 'message'));
  }
  final checked = integer(r, 'checked_at_ms');
  return ServiceUpdateState(
    phase: phase,
    channel: text(r, 'channel'),
    installedCode: integer(r, 'installed_code'),
    release: release,
    received: integer(r, 'received'),
    fromMirror: r['from_mirror'] == true,
    error: error,
    checkedAt: checked == 0
        ? null
        : DateTime.fromMillisecondsSinceEpoch(checked),
    authenticode: text(r, 'authenticode'),
  );
}
