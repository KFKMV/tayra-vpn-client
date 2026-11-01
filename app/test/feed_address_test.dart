import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/account/device_store.dart';

void main() {
  // Полевой отчёт 30.10.2026: «Продолжить на нём» давал адрес с format=sing-box, лента не разбиралась.
  test('feed address of the app device is always native-v1; a replaced one is marked', () {
    final bad = AppDeviceRecord(
      id: 5,
      name: 'Pixel',
      configUrl: Uri.parse('https://sub.example.net/sub/tok?format=sing-box'),
    );
    expect(
      bad.configUrl.toString(),
      'https://sub.example.net/sub/tok?format=native-v1',
    );
    expect(bad.configUrlFixed, isTrue);

    final none = AppDeviceRecord(
      id: 5,
      name: 'Pixel',
      configUrl: Uri.parse('https://sub.example.net/sub/tok'),
    );
    expect(none.configUrl.queryParameters['format'], 'native-v1');
    expect(none.configUrlFixed, isTrue);

    final good = AppDeviceRecord(
      id: 5,
      name: 'Pixel',
      configUrl: Uri.parse('https://sub.example.net/sub/tok?format=native-v1'),
    );
    expect(
      good.configUrl.toString(),
      'https://sub.example.net/sub/tok?format=native-v1',
    );
    expect(good.configUrlFixed, isFalse);
    // Запись, сохранённая с исправленным адресом, при чтении больше не исправляется.
    expect(good.withWgKey('k', 'amneziawg').configUrlFixed, isFalse);
  });
}
