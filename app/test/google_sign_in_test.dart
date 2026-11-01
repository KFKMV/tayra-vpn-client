import 'dart:math';

import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_api/tayra_api.dart';
import 'package:tayra_vpn/src/account/google_sign_in.dart';

void main() {
  test('S256 of RFC 7636: base64url of SHA-256 without padding', () {
    // SHA-256("test") = 9f86d081…0a08.
    expect(
      pkceChallenge('test'),
      'n4bQgYhMfWWaL-qgxVrQFaO_TxsrC4Is0V1sFbDwCgg',
    );
  });

  test('an attempt is taken once, by its purpose, state and in time', () {
    var now = DateTime.utc(2026, 10, 28, 10);
    final g = GoogleAttempts(now: () => now, random: Random(1));
    final a = g.start(GooglePurpose.signIn);
    expect(a.verifier, matches(RegExp(r'^[A-Za-z0-9_-]{43}$')));
    expect(a.state, matches(appStatePattern));
    expect(a.toString(), isNot(contains(a.verifier)));
    GoogleReturn ret(String state) => GoogleReturn(result: 'R', state: state);
    // Ответ привязки на экране входа не снимает попытку.
    expect(
      (g.take(ret(a.state), GooglePurpose.link) as GoogleRefused).reason,
      GoogleRefusal.otherPurpose,
    );
    final ok = g.take(ret(a.state), GooglePurpose.signIn) as GoogleAccepted;
    expect(ok.verifier, a.verifier);
    expect(
      (g.take(ret(a.state), GooglePurpose.signIn) as GoogleRefused).reason,
      GoogleRefusal.notStarted,
    );
    final b = g.start(GooglePurpose.link);
    expect(
      (g.take(
        ret('x' * b.state.length),
        GooglePurpose.link,
      ) as GoogleRefused).reason,
      GoogleRefusal.stateMismatch,
    );
    final c = g.start(GooglePurpose.link);
    now = now.add(GoogleAttempts.ttl + const Duration(seconds: 1));
    expect(
      (g.take(ret(c.state), GooglePurpose.link) as GoogleRefused).reason,
      GoogleRefusal.expired,
    );
  });
}
