// Список версий на векторах, подписанных releasesign (VPN-system cmd/releasesign, тестовый ключ testReleaseKey):
//   valid.json        — `sign --new` stable 1.2.0 (5), затем `sign --base` beta 1.3.0 (7): список 2, файлы по ABI;
//   beta_older.json   — поверх valid.json stable 1.4.0 (9): список 3, бета старше стабильного;
//   legacy.json       — stable без --abi-apk (формат до 25.10.2026), список 1;
// и векторы вне правил releasesign (подписаны тем же ключом программой на crypto/ed25519): wrong_package.json (чужой
// package), untrusted.json (другой ключ), two_keys.json (незнакомый ключ и наш — смена ключа), tampered.json
// (подменённая сумма APK), no_prefix.json (подпись без приставки формата), unknown_fields.json (незнакомые поля).
// Срок у всех — до 2027-01-23T18:03:04Z. *.bin — «APK» этих выпусков (s- — 1.2.0, b- — 1.3.0).
// С 26.10.2026 — заметки выпуска, ключ testNotesKey: notes.json — `sign --new --notes-file` stable 1.2.0 (5) с заметками
// ru и en (до 2027-01-24T11:55:08Z); bad_notes.json — тот же выпуск с заметками вне правил releasesign (`ru` пустой,
// `en` — число), список 2, подписан программой на crypto/ed25519.
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/log.dart';
import 'package:tayra_vpn/src/update/apk_check.dart';
import 'package:tayra_vpn/src/update/release_list.dart';
import 'package:tayra_vpn/src/update/update_config.dart';

import 'harness.dart';

final _now = DateTime.utc(2026, 11, 1);
final _keys = [base64.decode(testReleaseKey)];

Future<ReleaseList> _verify(
  String name, {
  DateTime? now,
  int minSequence = 0,
  List<String>? notes,
  List<Uint8List>? keys,
}) => verifyReleaseList(
  releaseFixture('$name.json'),
  trusted: keys ?? _keys,
  now: now ?? _now,
  minSequence: minSequence,
  note: (m) => notes?.add(m),
);

Matcher _code(String code) =>
    throwsA(isA<UpdateError>().having((e) => e.code, 'code', code));

ApkFacts _facts({
  String package = releasePackage,
  String version = '1.2.0',
  int code = 2005,
  List<String> certs = const [testReleaseCert],
  List<String> installed = const [testReleaseCert],
}) => ApkFacts(
  packageName: package,
  versionName: version,
  versionCode: code,
  certSha256: certs,
  installedPackage: releasePackage,
  installedVersionCode: 2001,
  installedCertSha256: installed,
);

void main() {
  test('a list signed by releasesign is accepted with both channels and per-ABI files', () async {
    final l = await _verify('valid');
    expect(l.sequence, 2);
    expect(l.keyId, 'dbb6cb6a5e81ba5b');
    expect(releaseKeyId(_keys.single), 'dbb6cb6a5e81ba5b');
    expect(l.expiresAt, DateTime.utc(2027, 1, 23, 18, 3, 4));
    expect(l.stable!.version, '1.2.0');
    expect(l.stable!.versionCode, 5);
    expect(l.stable!.published, DateTime.utc(2026, 10, 25));
    expect(l.stable!.signingCertSha256, testReleaseCert);
    expect(l.beta!.versionCode, 7);
    expect(l.beta!.abis!.keys, ['arm64-v8a', 'armeabi-v7a', 'x86_64']);
    // Суммы и размеры в списке — от тех самых файлов.
    for (final (prefix, e) in [('s', l.stable!), ('b', l.beta!)]) {
      for (final MapEntry(key: abi, value: f) in e.abis!.entries) {
        final bytes = releaseFixture('$prefix-$abi.bin');
        expect(f.sizeBytes, bytes.length, reason: abi);
        expect(crypto.sha256.convert(bytes).toString(), f.sha256, reason: abi);
        expect(
          f.url.toString(),
          'https://dl.tayravpn.com/android/tayra-${e.version}-${e.versionCode}-$abi.apk',
        );
      }
    }
    // Смена ключа: подпись незнакомым ключом пропускается.
    expect((await _verify('two_keys')).sequence, 2);
  });

  test('foreign key, tampered payload and a signature without the prefix are rejected', () async {
    for (final name in ['untrusted', 'tampered', 'no_prefix']) {
      await expectLater(
        _verify(name),
        _code(UpdateCodes.listSignatureInvalid),
        reason: name,
      );
    }
    // Ключа в сборке нет — тоже не подпись вписанным ключом.
    await expectLater(
      _verify('valid', keys: [Uint8List(32)]),
      _code(UpdateCodes.listSignatureInvalid),
    );
  });

  test('a list for another package is rejected', () async {
    await expectLater(
      _verify('wrong_package'),
      _code(UpdateCodes.listWrongApp),
    );
  });

  test('an expired list is rejected', () async {
    await expectLater(
      _verify('valid', now: DateTime.utc(2027, 1, 23, 18, 3, 4)),
      _code(UpdateCodes.listExpired),
    );
    expect(
      (await _verify(
        'valid',
        now: DateTime.utc(2027, 1, 23, 18, 3, 3),
      )).sequence,
      2,
    );
  });

  test('a list older than the accepted one is a rollback; the same sequence is accepted', () async {
    await expectLater(
      _verify('valid', minSequence: 3),
      _code(UpdateCodes.listRollback),
    );
    expect((await _verify('valid', minSequence: 2)).sequence, 2);
  });

  test('unknown fields are ignored with a log line, not rejected', () async {
    final notes = <String>[];
    final l = await _verify('unknown_fields', notes: notes);
    expect(l.beta!.version, '1.3.0');
    expect(notes, [
      'version list: unknown field payload.mirror_hint is ignored',
      'version list: unknown field payload.channels.beta.notes_url is ignored',
    ]);
  });

  test('damaged files are update_list_invalid', () async {
    for (final body in [
      'not json',
      '[]',
      '{"payload": 1, "signatures": []}',
      '{"payload": "%%", "signatures": []}',
    ]) {
      await expectLater(
        verifyReleaseList(
          utf8.encode(body),
          trusted: _keys,
          now: _now,
          minSequence: 0,
          note: (_) {},
        ),
        _code(UpdateCodes.listInvalid),
        reason: body,
      );
    }
  });

  test(
    'channel: stable takes stable, beta takes the newer of the two',
    () async {
      final l = await _verify('valid');
      expect(releaseFor(l, updateChannelStable)!.version, '1.2.0');
      expect(releaseFor(l, updateChannelBeta)!.version, '1.3.0');
      final older = await _verify('beta_older');
      expect(older.sequence, 3);
      expect(releaseFor(older, updateChannelBeta)!.version, '1.4.0');
      expect(releaseFor(older, updateChannelStable)!.versionCode, 9);
      final legacy = await _verify('legacy');
      expect(releaseFor(legacy, updateChannelBeta)!.version, '1.2.0');
    },
  );

  test('ABI: the first device ABI with a file; none — update_abi_unavailable; no abis — the main file', () async {
    final e = (await _verify('valid')).stable!;
    expect(
      fileFor(e, ['arm64-v8a', 'armeabi-v7a', 'armeabi']).abi,
      'arm64-v8a',
    );
    expect(fileFor(e, ['armeabi-v7a', 'armeabi']).abi, 'armeabi-v7a');
    final x86 = fileFor(e, ['x86_64', 'x86']);
    expect(x86.abi, 'x86_64');
    expect(x86.file.url.path, '/android/tayra-1.2.0-5-x86_64.apk');
    expect(
      () => fileFor(e, ['x86', 'mips']),
      _code(UpdateCodes.abiUnavailable),
    );
    final legacy = (await _verify('legacy')).stable!;
    expect(legacy.abis, isNull);
    final main = fileFor(legacy, ['x86']);
    expect(main.abi, isNull);
    expect(main.file.url.path, '/android/tayra-1.2.0-5.apk');
  });

  test('APK check: our package, the certificate of the list and of the installed app, a newer version', () async {
    final e = (await _verify('valid')).stable!;
    checkApk(_facts(), e);
    final other = 'ff' * 32;
    expect(
      () => checkApk(_facts(certs: [other]), e),
      _code(UpdateCodes.certMismatch),
    );
    expect(
      () => checkApk(_facts(certs: []), e),
      _code(UpdateCodes.certMismatch),
    );
    expect(
      () => checkApk(_facts(certs: [testReleaseCert, other]), e),
      _code(UpdateCodes.certMismatch),
    );
    expect(
      () => checkApk(_facts(installed: [other]), e),
      _code(UpdateCodes.certMismatch),
    );
    expect(
      () => checkApk(_facts(package: 'com.example'), e),
      _code(UpdateCodes.apkInvalid),
    );
    expect(
      () => checkApk(_facts(version: '1.3.0'), e),
      _code(UpdateCodes.apkInvalid),
    );
    expect(
      () => checkApk(_facts(code: 2001), e),
      _code(UpdateCodes.apkInvalid),
    );
  });

  test('build parameters: no keys — updates off and logged; bad key or mirror — start error', () {
    final log = AppLog();
    final off = UpdateConfig.parse(pubkeys: '', mirror: '', log: log);
    expect(off.enabled, isFalse);
    expect(
      log.entries.single.message,
      contains('updates are off in this build (RELEASE_LIST_PUBKEYS not set)'),
    );
    final log2 = AppLog();
    final on = UpdateConfig.parse(
      pubkeys: ' $testReleaseKey , ',
      mirror: 'https://mirror.example.org/tayra',
      log: log2,
    );
    expect(on.keys, hasLength(1));
    expect(
      on.mirrorList.toString(),
      'https://mirror.example.org/tayra/android/versions.json',
    );
    expect(
      on
          .mirrorOf(
            Uri.parse(
              'https://dl.tayravpn.com/android/tayra-1.2.0-5-x86_64.apk',
            ),
          )
          .toString(),
      'https://mirror.example.org/tayra/android/tayra-1.2.0-5-x86_64.apk',
    );
    final line = log2.entries.single.message;
    expect(line, contains('keys=dbb6cb6a5e81ba5b'));
    expect(line, contains('mirror=set'));
    // Резервный адрес в журнал не пишется.
    expect(line, isNot(contains('mirror.example.org')));
    expect(
      UpdateConfig.parse(
        pubkeys: testReleaseKey,
        mirror: '',
        log: AppLog(),
      ).mirror,
      isNull,
    );
    for (final (keys, mirror) in [
      ('not base64!', ''),
      (base64.encode(List.filled(31, 1)), ''),
      (testReleaseKey, 'http://mirror.example.org'),
      (testReleaseKey, 'https://mirror.example.org/?a=1'),
    ]) {
      expect(
        () => UpdateConfig.parse(pubkeys: keys, mirror: mirror, log: AppLog()),
        throwsFormatException,
        reason: '$keys $mirror',
      );
    }
  });

  group('release notes', () {
    final notesKeys = [base64.decode(testNotesKey)];

    test('notes signed by releasesign are read by language', () async {
      final log = <String>[];
      final l = await _verify('notes', keys: notesKeys, notes: log);
      expect(log, isEmpty);
      expect(l.stable!.versionCode, 5);
      expect(l.stable!.notes!.keys, unorderedEquals(['ru', 'en']));
      expect(
        l.stable!.notes!['ru'],
        'Плашка обновления стала заметнее и нажимается целиком.\nПосле обновления VPN подключается снова.',
      );
    });

    test('lists without notes give null: only the version is shown', () async {
      expect((await _verify('valid')).stable!.notes, isNull);
      expect((await _verify('legacy')).stable!.notes, isNull);
    });

    test(
      'notes outside the rules are ignored with a log line, the release stays',
      () async {
        final log = <String>[];
        final l = await _verify('bad_notes', keys: notesKeys, notes: log);
        expect(l.stable!.versionCode, 5);
        expect(l.stable!.notes, isNull);
        expect(
          log.single,
          startsWith(
            'version list: payload.channels.stable.notes are ignored: ',
          ),
        );
      },
    );

    test('the language rule: the interface language, then en, then ru', () {
      const both = {'ru': 'Текст', 'en': 'Text'};
      expect(releaseNotesFor(both, 'ru'), (text: 'Текст', lang: 'ru'));
      expect(releaseNotesFor(both, 'en'), (text: 'Text', lang: 'en'));
      expect(releaseNotesFor(both, 'de'), (text: 'Text', lang: 'en'));
      expect(releaseNotesFor({'ru': 'Текст'}, 'en'), (
        text: 'Текст',
        lang: 'ru',
      ));
      expect(releaseNotesFor({'de': 'Text'}, 'en'), isNull);
      expect(releaseNotesFor(null, 'ru'), isNull);
    });
  });
}
