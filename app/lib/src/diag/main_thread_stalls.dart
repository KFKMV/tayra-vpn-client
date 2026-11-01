import 'package:flutter/services.dart';

import '../log.dart';
import '../platform/platform_api.g.dart';
import 'jank_watch.dart';

/// Зависания главного потока Android (MainThreadWatch.kt, мост «платформа») — в [JankWatch]: шаг и порог задаёт
/// интерфейс ([JankWatch.lagTick], [JankWatch.threshold]), служба их не знает. Только Android, создаётся в main.dart.
class AndroidMainThreadStalls implements UiStallListener {
  AndroidMainThreadStalls(this._jank, this._log);

  final JankWatch _jank;
  final AppLog _log;

  /// Подписка и включение слежения; отказ — строка `error` (зависания главного потока тогда не видны, остальные — да).
  Future<void> start() async {
    UiStallListener.setUp(this);
    try {
      await PlatformHostApi().watchMainThread(
        JankWatch.lagTick.inMilliseconds,
        _jank.threshold.inMilliseconds,
      );
    } on PlatformException catch (e) {
      _log.error(
        'android main thread watch is not started: its stalls are not logged',
        e,
      );
    }
  }

  @override
  void onMainThreadStall(int millis) =>
      _jank.onMainThreadStall(Duration(milliseconds: millis));
}
