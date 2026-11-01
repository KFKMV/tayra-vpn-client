// APK в Telegram-боте (bot_apk.dart): значение start по ABI и порядок ссылок tg:// → https://t.me.
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/update/bot_apk.dart';

void main() {
  test('start: the ABI the bot knows, otherwise the variant choice', () {
    expect(botApkStart('arm64-v8a'), 'apk_arm64-v8a');
    expect(botApkStart('armeabi-v7a'), 'apk_armeabi-v7a');
    expect(botApkStart('x86_64'), 'apk_choose');
    expect(botApkStart(null), 'apk_choose');
  });

  test('ABI: the update file first, then the best device ABI the bot has', () {
    expect(botApkAbi('armeabi-v7a', const ['arm64-v8a']), 'armeabi-v7a');
    expect(botApkAbi(null, const ['x86_64', 'arm64-v8a']), 'arm64-v8a');
    expect(botApkAbi('x86_64', const ['x86_64']), isNull);
  });

  test('links: tg://resolve first, then https://t.me', () {
    expect(botApkLinks('tayravpnbot', 'arm64-v8a'), [
      Uri.parse('tg://resolve?domain=tayravpnbot&start=apk_arm64-v8a'),
      Uri.parse('https://t.me/tayravpnbot?start=apk_arm64-v8a'),
    ]);
  });
}
