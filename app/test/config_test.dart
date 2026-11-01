import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/config.dart';
import 'package:tayra_vpn/src/log.dart';

void main() {
  test('defaults are explicit and logged', () {
    final log = AppLog();
    final c = AppConfig.parse(apiUrl: '', timeoutSeconds: '', log: log);
    expect(c.apiUrl.toString(), AppConfig.defaultApiUrl);
    expect(
      c.requestTimeout,
      const Duration(seconds: AppConfig.defaultTimeoutSeconds),
    );
    expect(
      log.entries.single.message,
      contains('api_url=https://app.tayravpn.net (default)'),
    );
    expect(log.entries.single.message, contains('api_timeout=20s (default)'));
    expect(c.directFallback, isTrue);
    expect(
      log.entries.single.message,
      contains('api_direct_fallback=on (default)'),
    );
  });

  test('the direct fallback is on, off or a start error', () {
    final log = AppLog();
    final off = AppConfig.parse(
      apiUrl: '',
      timeoutSeconds: '',
      directFallback: 'off',
      log: log,
    );
    expect(off.directFallback, isFalse);
    expect(log.entries.single.message, contains('api_direct_fallback=off'));
    expect(log.entries.single.message, isNot(contains('off (default)')));
    expect(
      () => AppConfig.parse(
        apiUrl: '',
        timeoutSeconds: '',
        directFallback: 'yes',
        log: AppLog(),
      ),
      throwsFormatException,
    );
  });

  test('given values are used and invalid ones fail the start', () {
    final c = AppConfig.parse(
      apiUrl: 'https://app.example.net/',
      timeoutSeconds: '5',
      log: AppLog(),
    );
    expect(c.apiUrl.toString(), 'https://app.example.net');
    for (final bad in [
      'http://app.example.net',
      'https://app.example.net/v1',
      'nonsense',
    ]) {
      expect(
        () => AppConfig.parse(apiUrl: bad, timeoutSeconds: '', log: AppLog()),
        throwsFormatException,
        reason: bad,
      );
    }
    expect(
      () => AppConfig.parse(apiUrl: '', timeoutSeconds: '0', log: AppLog()),
      throwsFormatException,
    );
  });

  test('api address list: TAYRA_API_URLS, or TAYRA_API_URL only with a line in the log', () {
    final log = AppLog();
    final one = AppConfig.parse(apiUrl: '', timeoutSeconds: '', log: log);
    expect(one.apiUrls, [Uri.parse(AppConfig.defaultApiUrl)]);
    expect(one.primaryRetry, const Duration(minutes: 10));
    final line = log.entries.single.message;
    expect(
      line,
      contains('api_urls=1 (TAYRA_API_URLS not set: TAYRA_API_URL only)'),
    );
    expect(line, contains('api_primary_retry=10min (default)'));

    final log2 = AppLog();
    final many = AppConfig.parse(
      apiUrl: '',
      apiUrls: 'https://app.example.net, https://r1.example.org/',
      timeoutSeconds: '',
      primaryRetryMinutes: '30',
      log: log2,
    );
    expect(many.apiUrls.map((u) => u.toString()), [
      'https://app.example.net',
      'https://r1.example.org',
    ]);
    expect(many.apiUrl.host, 'app.example.net');
    expect(many.primaryRetry, const Duration(minutes: 30));
    // Резервный адрес в журнал не пишется — только число адресов.
    expect(log2.entries.single.message, contains('api_urls=2 '));
    expect(log2.entries.single.message, isNot(contains('r1.example.org')));

    for (final (url, urls, retry) in [
      ('', 'https://a.example.net,http://b.example.net', ''),
      ('', 'https://a.example.net,https://a.example.net', ''),
      ('https://other.example.net', 'https://a.example.net', ''),
      ('', 'https://a.example.net', '0'),
    ]) {
      expect(
        () => AppConfig.parse(
          apiUrl: url,
          apiUrls: urls,
          timeoutSeconds: '',
          primaryRetryMinutes: retry,
          log: AppLog(),
        ),
        throwsFormatException,
        reason: '$url | $urls | $retry',
      );
    }
  });

  test('bot name: explicit default in the log, a given one is checked', () {
    final log = AppLog();
    final c = AppConfig.parse(apiUrl: '', timeoutSeconds: '', log: log);
    expect(c.botUsername, AppConfig.defaultBotUsername);
    expect(log.entries.single.message, contains('bot=@tayravpnbot (default)'));
    final given = AppConfig.parse(
      apiUrl: '',
      timeoutSeconds: '',
      botUsername: '@tayra_test_bot',
      log: AppLog(),
    );
    expect(given.botUsername, 'tayra_test_bot');
    for (final bad in ['abc', 'bad name', '1bot_name', 'x' * 33]) {
      expect(
        () => AppConfig.parse(
          apiUrl: '',
          timeoutSeconds: '',
          botUsername: bad,
          log: AppLog(),
        ),
        throwsFormatException,
        reason: bad,
      );
    }
  });
}
