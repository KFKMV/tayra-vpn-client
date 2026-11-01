import 'dart:ffi';
import 'dart:isolate';

import 'package:ffi/ffi.dart';

import 'ipc.dart';

/// Названия стран на Windows — из ICU самой Windows (`icu.dll`, есть с Windows 10 1903; поддерживаются 10 22H2 и 11),
/// без сети: те же данные CLDR, что у ICU Android (PlatformHostApi.countryNames) и Intl.DisplayNames кабинета. Вызов —
/// в отдельном изоляте: первое обращение к данным языка читает их с диска, а поток интерфейса ждать не должен.
/// Названия нет (ICU вернул сам код) — кода нет в ответе, как на Android. icu.dll не загрузился — [IpcError]
/// `country_names_unavailable`: экран показывает коды, причина — в журнале (AccountController).
Future<Map<String, String>> windowsCountryNames(
  List<String> codes,
  String lang,
) async {
  final out = await Isolate.run(() => _names(codes, lang));
  if (out case (null, final String error)) {
    throw IpcError('country_names_unavailable', error);
  }
  return out.$1!;
}

typedef _DisplayCountryC = Int32 Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Uint16>,
  Int32,
  Pointer<Int32>,
);
typedef _DisplayCountryD = int Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Uint16>,
  int,
  Pointer<Int32>,
);

/// Код страны ISO 3166-1 alpha-2: другое ICU не спрашиваем.
final _countryCode = RegExp(r'^[A-Z]{2}$');

/// Ответ изолята: названия или текст отказа.
(Map<String, String>?, String?) _names(List<String> codes, String lang) {
  final _DisplayCountryD display;
  try {
    display = DynamicLibrary.open('icu.dll')
        .lookupFunction<_DisplayCountryC, _DisplayCountryD>(
          'uloc_getDisplayCountry',
        );
  } on Object catch (e) {
    return (null, 'icu.dll is not available: $e');
  }
  const cap = 128;
  final buf = calloc<Uint16>(cap);
  final status = calloc<Int32>();
  final shown = lang.toNativeUtf8();
  try {
    final out = <String, String>{};
    for (final code in codes) {
      if (!_countryCode.hasMatch(code)) continue;
      final locale = 'und_$code'.toNativeUtf8();
      try {
        status.value = 0;
        final n = display(locale, shown, buf, cap, status);
        // U_FAILURE — status > 0; предупреждения (< 0: данные языка взяты у родителя) названия не портят.
        if (status.value > 0 || n <= 0 || n > cap) continue;
        final name = String.fromCharCodes(buf.asTypedList(n));
        if (name.isNotEmpty && name != code) out[code] = name;
      } finally {
        calloc.free(locale);
      }
    }
    return (out, null);
  } finally {
    calloc.free(buf);
    calloc.free(status);
    calloc.free(shown);
  }
}
