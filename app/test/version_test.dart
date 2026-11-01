import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/src/version.dart';

void main() {
  test('version constants match pubspec.yaml', () {
    final line = File('pubspec.yaml')
        .readAsLinesSync()
        .firstWhere((l) => l.startsWith('version:'));
    expect(line.trim(), 'version: $appVersionName+$appVersionCode');
  });
}
