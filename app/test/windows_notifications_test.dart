// Уведомления Windows (platform/windows/notifications.dart, W3): какой переход VPN что сообщает и что каждое
// уведомление — своя настройка. Настоящее всплывающее уведомление и нажатие на него — машина владельца (docs/08).
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:tayra_vpn/l10n/app_localizations.dart';
import 'package:tayra_vpn/src/log.dart';
import 'package:tayra_vpn/src/platform/windows/notifications.dart';
import 'package:tayra_vpn/src/settings/local_settings.dart';
import 'package:tayra_vpn/src/vpn/vpn_controller.dart';

import 'harness.dart';
import 'windows_fake_service.dart';
import 'windows_shell_fakes.dart';

final _holding = VpnHold(reason: killSwitchHoldReason, mode: 'blocked');
final _bootHold = VpnHold(reason: killSwitchBootHoldReason, mode: 'blocked');

void main() {
  test('which transition notifies what', () {
    VpnStatus st(VpnStateKind k, {VpnHold? hold, bool bound = true}) =>
        vpnStatus(
          k,
          hold: hold,
          errorCode: k == VpnStateKind.failed ? 'probe_failed' : null,
        )..serviceBound = bound;
    WindowsNotice? n(VpnStatus? a, VpnStatus b, {bool other = false}) =>
        noticeFor(a, b, otherOwner: other);
    final c = VpnStateKind.connected,
        cg = VpnStateKind.connecting,
        r = VpnStateKind.reconnecting;
    final f = VpnStateKind.failed,
        d = VpnStateKind.disconnected,
        dg = VpnStateKind.disconnecting;
    // Первое состояние после запуска — не переход.
    expect(n(null, st(c)), isNull);
    expect(n(st(cg), st(c)), WindowsNotice.connected);
    expect(n(st(VpnStateKind.probing), st(c)), WindowsNotice.connected);
    expect(n(st(r), st(c)), WindowsNotice.reconnected);
    expect(n(st(c), st(c)), isNull);
    expect(n(st(VpnStateKind.checking), st(c)), isNull);
    expect(n(st(c), st(f)), WindowsNotice.lost);
    expect(n(st(r), st(f)), WindowsNotice.lost);
    // «Отключить» — через «отключаемся»: не «отключился сам».
    expect(n(st(c), st(dg)), isNull);
    expect(n(st(dg), st(d)), isNull);
    // Первое подключение не удалось — не «отключился» (подключения не было).
    expect(n(st(cg), st(f)), isNull);
    // Kill switch держит без туннеля — «Интернет закрыт» (важнее «отключился»), один раз.
    expect(n(st(r), st(f, hold: _holding)), WindowsNotice.killSwitch);
    expect(n(st(f, hold: _holding), st(f, hold: _holding)), isNull);
    expect(
      n(st(cg, hold: _holding), st(f, hold: _holding)),
      WindowsNotice.killSwitch,
    );
    // Служба недоступна — не переход VPN.
    expect(n(st(c), st(f, bound: false)), isNull);
    expect(n(st(d, bound: false), st(c)), isNull);
    // VPN другого пользователя Windows — только «Интернет закрыт».
    expect(n(st(cg), st(c), other: true), isNull);
    expect(n(st(c), st(f), other: true), isNull);
    expect(
      n(st(r), st(f, hold: _holding), other: true),
      WindowsNotice.killSwitch,
    );
  });

  test('the internet closed since the computer started: one warning per hold, also first and for another user', () {
    VpnStatus st(VpnStateKind k, {VpnHold? hold, bool bound = true}) =>
        vpnStatus(
          k,
          hold: hold,
          errorCode: k == VpnStateKind.failed ? 'network_unavailable' : null,
        )..serviceBound = bound;
    final cg = VpnStateKind.connecting, f = VpnStateKind.failed;
    // Отказ после «подключаемся» с удержанием (HoldAtBoot службы) — предупреждение, а не «Интернет закрыт».
    expect(
      noticeFor(
        st(cg, hold: _bootHold),
        st(f, hold: _bootHold),
        otherOwner: false,
      ),
      WindowsNotice.bootHold,
    );
    // Первое состояние после запуска интерфейса (Tayra запустилась при входе в Windows уже после отказа).
    expect(
      noticeFor(null, st(f, hold: _bootHold), otherOwner: false),
      WindowsNotice.bootHold,
    );
    // Другому пользователю Windows — тоже: интернет закрыт и у него.
    expect(
      noticeFor(
        st(cg, hold: _bootHold),
        st(f, hold: _bootHold),
        otherOwner: true,
      ),
      WindowsNotice.bootHold,
    );
    // Уже предупредили — повторы службы ничего не показывают.
    expect(
      noticeFor(
        st(cg, hold: _bootHold),
        st(f, hold: _bootHold),
        otherOwner: false,
        bootWarned: true,
      ),
      isNull,
    );
    // Пока ждём сеть или подключаемся — не отказ: предупреждения ещё нет.
    expect(noticeFor(null, st(cg, hold: _bootHold), otherOwner: false), isNull);
    // Служба недоступна — не предупреждение.
    expect(
      noticeFor(null, st(f, hold: _bootHold, bound: false), otherOwner: false),
      isNull,
    );
    // Подключился после удержания — обычное «VPN подключён».
    expect(
      noticeFor(
        st(cg, hold: _bootHold),
        st(VpnStateKind.connected),
        otherOwner: false,
        bootWarned: true,
      ),
      WindowsNotice.connected,
    );
  });

  test('texts carry no server parameters', () async {
    final l = await AppLocalizations.delegate.load(const Locale('en'));
    final s = vpnStatus(VpnStateKind.failed, errorCode: 'network_unavailable');
    expect(
      noticeText(l, WindowsNotice.connected, s, place: 'Germany, Frankfurt'),
      ('VPN connected', 'Germany, Frankfurt'),
    );
    expect(noticeText(l, WindowsNotice.lost, s).$1, 'VPN disconnected');
    expect(
      noticeText(l, WindowsNotice.killSwitch, s).$1,
      'Internet access blocked',
    );
    expect(noticeText(l, WindowsNotice.bootHold, s), (
      'Internet access blocked',
      l.homeKillSwitchBootHolding,
    ));
    expect(
      noticeText(l, WindowsNotice.update, s, version: '1.0.0').$2,
      contains('1.0.0'),
    );
  });

  testWidgets(
    'each notification is a setting: on by default except reconnected; off is logged',
    (tester) async {
      final p = FakePanel();
      final svc = FakeWindowsService(p.client());
      final h = await windowsHarness(
        panel: p,
        service: svc,
        token: 't',
        device: deviceRecord(),
      );
      final log = AppLog();
      final settings = await LocalSettingsStore.open(
        MemorySettingsBackend(),
        localSettingSpecsFor(windows: true),
        log,
      );
      final host = FakeShellHost();
      final l = await AppLocalizations.delegate.load(const Locale('en'));
      final notifier = WindowsNotifier(
        host: host,
        vpn: h.services.vpn,
        settings: settings,
        log: log,
        strings: () => l,
        place: (_) => 'Germany, Frankfurt',
      );
      await tester.pumpAndSettle();
      notifier.start();
      void go(String state, {String? code, String ks = 'off'}) {
        svc
          ..state = state
          ..errorCode = code
          ..killSwitch = ks
          ..publish();
      }

      go('connecting');
      await tester.pumpAndSettle();
      go('connected');
      await tester.pumpAndSettle();
      expect(host.notices, [('VPN connected', 'Germany, Frankfurt')]);
      // «Переподключение» по умолчанию включено (решение владельца 03.11.2026).
      go('reconnecting');
      await tester.pumpAndSettle();
      go('connected');
      await tester.pumpAndSettle();
      expect(host.notices.last.$1, 'VPN connected again');
      expect(host.notices, hasLength(2));
      // Выключено — строка журнала, уведомления нет.
      await settings.set(notifyReconnectedKey, 'false');
      go('reconnecting');
      await tester.pumpAndSettle();
      go('connected');
      await tester.pumpAndSettle();
      expect(host.notices, hasLength(2));
      expect(
        log.entries.map((e) => e.message),
        contains(
          'windows notification reconnected: off (notify_vpn_reconnected=false)',
        ),
      );
      await settings.set(notifyLostKey, 'false');
      go('failed', code: 'probe_failed');
      await tester.pumpAndSettle();
      expect(host.notices, hasLength(2));
      notifier.stop();
    },
  );

  testWidgets(
    'the warning about the internet closed since the computer started is shown even with notifications off, once per hold',
    (tester) async {
      final p = FakePanel();
      final svc = FakeWindowsService(p.client())
        ..state = 'failed'
        ..errorCode = 'network_unavailable'
        ..killSwitch = 'holding'
        ..killSwitchReason = 'boot_connect';
      final h = await windowsHarness(
        panel: p,
        service: svc,
        token: 't',
        device: deviceRecord(),
      );
      final log = AppLog();
      final settings = await LocalSettingsStore.open(
        MemorySettingsBackend(),
        localSettingSpecsFor(windows: true),
        log,
      );
      await settings.set(notifyKillSwitchKey, 'false');
      final host = FakeShellHost();
      final l = await AppLocalizations.delegate.load(const Locale('en'));
      final notifier = WindowsNotifier(
        host: host,
        vpn: h.services.vpn,
        settings: settings,
        log: log,
        strings: () => l,
        place: (_) => null,
      );
      // Интерфейс запустился, когда служба уже держит: предупреждение — первым состоянием.
      await tester.pumpAndSettle();
      notifier.start();
      await tester.pumpAndSettle();
      expect(host.notices, [
        ('Internet access blocked', l.homeKillSwitchBootHolding),
      ]);
      expect(
        log.entries.map((e) => e.message),
        contains(startsWith('windows notification bootHold: always shown')),
      );
      void go(String state, {String? code, String ks = 'holding'}) {
        svc
          ..state = state
          ..errorCode = code
          ..killSwitch = ks
          ..publish();
      }

      // Повторы службы — без новых уведомлений.
      for (var i = 0; i < 3; i++) {
        go('connecting');
        await tester.pumpAndSettle();
        go('failed', code: 'no_working_endpoint');
        await tester.pumpAndSettle();
      }
      expect(host.notices, hasLength(1));
      // «Отключить» вернул интернет; следующая загрузка с удержанием — снова предупреждение.
      go('disconnected', ks: 'off');
      await tester.pumpAndSettle();
      go('connecting');
      await tester.pumpAndSettle();
      go('failed', code: 'network_unavailable');
      await tester.pumpAndSettle();
      expect(host.notices, hasLength(2));
      notifier.stop();
    },
  );
}
