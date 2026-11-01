// Генератор lib/src/errors/server_error_text.dart из шаблона ARB (lib/l10n/app_en.arb): текст каждого кода сервера
// (раздел errors словаря панели, ключи errors<Код>) с его подстановками из params ошибки. После обновления ARB:
//   cd app && dart run tool/gen_server_error_text.dart && dart format lib/src/errors/server_error_text.dart
// test/l10n_test.dart сверяет список кодов файла с ARB: новый код в ARB без текста здесь не останется.
import 'dart:convert';
import 'dart:io';

void main() {
  final arb = jsonDecode(
    File('lib/l10n/app_en.arb').readAsStringSync(),
  ) as Map<String, Object?>;
  File('lib/src/errors/server_error_text.dart')
      .writeAsStringSync(generateServerErrorText(arb));
}

/// errorsDeviceLimitReached → device_limit_reached, errorsHttp404 → http_404.
String codeOf(String key) {
  final name = key.substring('errors'.length);
  final b = StringBuffer();
  for (var i = 0; i < name.length; i++) {
    final c = name[i];
    final upper = c.toUpperCase() == c && c.toLowerCase() != c;
    final digit = RegExp(r'\d').hasMatch(c);
    final prevDigit = i > 0 && RegExp(r'\d').hasMatch(name[i - 1]);
    if (i > 0 && (upper || (digit && !prevDigit))) b.write('_');
    b.write(c.toLowerCase());
  }
  return b.toString();
}

String generateServerErrorText(Map<String, Object?> arb) {
  final keys = arb.keys.where((k) => k.startsWith('errors')).toList()..sort();
  final b = StringBuffer()
    ..writeln(
      '// Сгенерировано tool/gen_server_error_text.dart из lib/l10n/app_en.arb — не править вручную.',
    )
    ..writeln('//')
    ..writeln(
      '// Текст кода ошибки сервера (раздел errors словаря панели) с подстановками из params. Подстановки нет —',
    )
    ..writeln(
      '// null: вызывающий показывает текст сервера и код в скобках (docs/05-errors.md), а не «пустую» подстановку.',
    )
    ..writeln()
    ..writeln("import '../../l10n/app_localizations.dart';")
    ..writeln()
    ..writeln('/// Коды сервера, у которых есть текст в ARB.')
    ..writeln('const serverErrorCodes = {');
  for (final k in keys) {
    b.writeln("  '${codeOf(k)}',");
  }
  b
    ..writeln('};')
    ..writeln()
    ..writeln(
      'String? serverErrorText(AppLocalizations l, String code, Map<String, Object?> p) {',
    )
    ..writeln('  switch (code) {');
  for (final k in keys) {
    final meta = arb['@$k'] as Map<String, Object?>?;
    final ph = ((meta?['placeholders'] as Map<String, Object?>?) ?? const {})
        .keys
        .toList();
    b.writeln("    case '${codeOf(k)}':");
    if (ph.isEmpty) {
      b.writeln('      return l.$k;');
      continue;
    }
    // Имя подстановки в params — как у сервера: слово Dart получило «_» в ARB (with → with_).
    final conds = [
      for (final n in ph)
        "p['${n.endsWith('_') ? n.substring(0, n.length - 1) : n}']",
    ];
    b.writeln('      final args = [${conds.join(', ')}];');
    b.writeln('      if (args.contains(null)) return null;');
    b.writeln(
      '      return l.$k(${[for (var i = 0; i < ph.length; i++) 'args[$i]!'].join(', ')});',
    );
  }
  b
    ..writeln('  }')
    ..writeln('  return null;')
    ..writeln('}');
  return b.toString();
}
