/// APK в Telegram-боте — запасной канал скачивания (docs/07, «Обновления», «APK в Telegram-боте»; VPN-system docs/16,
/// «APK в Telegram-боте»): когда загрузка обновления не удалась ни с одного источника (dl.tayravpn.com, резервное
/// хранилище сборки, копия на каждом адресе панели), экран обновления предлагает получить файл у бота
/// (`AppConfig.botUsername`, `--dart-define=TAYRA_BOT_USERNAME`). Бот присылает APK в чат со своих серверов Telegram.
///
/// Ссылка несёт ABI устройства (`start=apk_<ABI>`): бот сразу присылает нужный вариант. Бот знает только
/// [botApkAbis]; другой ABI (эмулятор x86_64) или неизвестный — без ABI (`start=apk_choose`): бот предлагает выбрать.
library;

/// ABI, файлы которых есть в боте (VPN-system `botapk.ABIs`).
const botApkAbis = ['arm64-v8a', 'armeabi-v7a'];

/// Значение `start` для бота: `apk_<ABI>` для [botApkAbis], иначе `apk_choose` (бот показывает выбор варианта).
String botApkStart(String? abi) =>
    'apk_${abi != null && botApkAbis.contains(abi) ? abi : 'choose'}';

/// ABI для бота: файл обновления по ABI ([chosen]), иначе первый из ABI устройства ([device], лучший первым), который
/// есть в боте; иначе null (выбор варианта в боте).
String? botApkAbi(String? chosen, List<String> device) {
  if (chosen != null && botApkAbis.contains(chosen)) return chosen;
  for (final a in device) {
    if (botApkAbis.contains(a)) return a;
  }
  return null;
}

/// Ссылки на бота по порядку: `tg://resolve` — сразу приложение Telegram (домен t.me при этом не нужен, он бывает
/// заблокирован), затем `https://t.me/<бот>` — если приложения Telegram нет (откроет браузер или Telegram по App Link).
List<Uri> botApkLinks(String bot, String? abi) {
  final start = botApkStart(abi);
  return [
    Uri(
      scheme: 'tg',
      host: 'resolve',
      queryParameters: {'domain': bot, 'start': start},
    ),
    Uri.https('t.me', '/$bot', {'start': start}),
  ];
}
