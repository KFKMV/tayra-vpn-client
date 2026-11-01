package com.tayravpn.app.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import org.json.JSONException
import org.json.JSONObject
import java.io.File

/**
 * Подключение при включении телефона и передача VPN другому приложению (docs/07-configuration.md, «Подключение при
 * включении телефона» и «Передача VPN другому приложению»). Здесь — правила (unit-тесты на JVM) и отметка передачи;
 * приёмник загрузки — BlockStart.kt (BootReceiver), подключение — [TayraVpnService] (ACTION_CONNECT_ON_BOOT).
 *
 * **Почему фоновые пути не зовут `VpnService.prepare`, пока VPN у другого приложения.** `prepare` не только проверяет
 * разрешение: если пользователь уже разрешал Tayra VPN, Android без окна делает Tayra текущим VPN-приложением, а VPN
 * другого приложения отзывает (`Vpn.prepare` → `prepareInternal` в AOSP; javadoc `VpnService.prepare`: «право
 * отзывается, когда его получает другое приложение»). Вызов из приёмника загрузки, после обновления или при
 * перерасчёте блокировки молча выключил бы WireGuard или другой VPN, который пользователь только что включил, —
 * «борьба» за VPN. Поэтому:
 * - после `onRevoke` служба ставит отметку передачи ([HandOverMark]); пока она стоит, фоновые пути `prepare` не зовут
 *   ([backgroundClaim]), строка в журнале с причиной; снимает её только действие пользователя («Подключить» в
 *   приложении, уведомлении, на плитке), запуск системой как постоянной VPN и перезагрузка (после неё VPN ни у кого нет);
 * - приёмники загрузки и обновления ещё и смотрят, работает ли сейчас VPN другого приложения ([otherVpnActive]): у
 *   процесса `:vpn` в это время своего интерфейса нет, значит, видимая сеть VPN — чужая.
 */
object AutoStartCodes {
    /** Работает VPN другого приложения: Tayra его не выключает. */
    const val OTHER_VPN = "autoconnect_other_vpn"

    /** `VpnService.prepare` вернул Intent: разрешения VPN нет или «Постоянная VPN» назначена другому приложению. */
    const val NO_PERMISSION = "autoconnect_no_permission"

    /** У службы нет источника ленты: на телефоне не выполнен вход (или устройство удалено). */
    const val SIGNED_OUT = "autoconnect_signed_out"

    /** Источник есть, сохранённой ленты нет: подключаться не по чему. */
    const val NO_FEED = "autoconnect_no_feed"

    /** Android не дал запустить службу переднего плана из BOOT_COMPLETED (ForegroundServiceStartNotAllowedException и др.). */
    const val START_FAILED = "autoconnect_start_failed"
}

/** Что делать после загрузки телефона. */
enum class BootStep {
    /** Поднять службу с ACTION_CONNECT_ON_BOOT: блокировка (если нужна), затем подключение. */
    CONNECT,

    /** Подключение при включении выключено: поднять службу только для блокировки приложений (ACTION_BLOCK). */
    BLOCK,

    /** Ничего не запускать. */
    NONE,
}

/**
 * Решение после загрузки: [step]; [code] — почему Tayra не подключилась ([AutoStartCodes]; только когда подключение
 * при включении включено — тогда уведомление «Tayra не подключилась при включении телефона»); [why] — строка журнала
 * (всегда).
 */
data class BootDecision(val step: BootStep, val code: String?, val why: String)

/**
 * Что делать после BOOT_COMPLETED. [connectOnBoot] — настройка `connect_on_boot`; [blockWanted] — отметка блокировки
 * приложений (BlockMarker); [serviceRunning] — служба уже работает в процессе (её запустил Android как постоянную VPN
 * раньше BOOT_COMPLETED): тогда она решает сама по своему состоянию, а видимая сеть VPN может быть её собственной.
 * [otherVpn] и [permitted] зовутся лениво и по порядку: сначала «работает ли чужой VPN», и только если нет —
 * `VpnService.prepare` ([permitted]), который при чужом VPN забрал бы его (см. описание файла). [otherVpn] null —
 * Android не ответил: решение идёт дальше, строка в журнале об этом есть в [BootDecision.why].
 *
 * Подключение и блокировка после перезагрузки совместимы: при CONNECT служба сначала поднимает блокирующий VPN (если
 * он нужен) и затем подключается — как «Подключить» при работающей блокировке; взаимоисключения нет.
 */
fun bootDecision(
    connectOnBoot: Boolean,
    blockWanted: Boolean,
    serviceRunning: Boolean,
    otherVpn: () -> Boolean?,
    permitted: () -> Boolean,
): BootDecision {
    if (!connectOnBoot && !blockWanted) {
        return BootDecision(BootStep.NONE, null, "connect on boot is off and no app blocking is needed: nothing to start")
    }
    val want = if (connectOnBoot) BootStep.CONNECT else BootStep.BLOCK
    val what = if (connectOnBoot) "connect on boot" else "app blocking after a reboot"
    if (serviceRunning) {
        return BootDecision(want, null, "$what: the vpn service already runs (android started it as the always-on vpn): it decides by its state")
    }
    val other = otherVpn()
    if (other == true) {
        return BootDecision(
            BootStep.NONE, if (connectOnBoot) AutoStartCodes.OTHER_VPN else null,
            "$what: another vpn app is on: tayra does not take the vpn from it (the user connects when needed)",
        )
    }
    val unknown = if (other == null) " (android did not tell whether another vpn is on)" else ""
    if (!permitted()) {
        return BootDecision(
            BootStep.NONE, if (connectOnBoot) AutoStartCodes.NO_PERMISSION else null,
            "$what: no vpn permission (or another app is the always-on vpn)$unknown: not started until the app is opened",
        )
    }
    return BootDecision(want, null, "$what: the vpn service is started$unknown")
}

/** Подключаться ли службе после загрузки: null — да; иначе код [AutoStartCodes] (нет входа, нет сохранённой ленты). */
fun bootConnectProblem(signedIn: Boolean, savedFeed: Boolean): String? = when {
    !signedIn -> AutoStartCodes.SIGNED_OUT
    !savedFeed -> AutoStartCodes.NO_FEED
    else -> null
}

/** Можно ли фоновому пути (без действия пользователя) звать `VpnService.prepare`: [allowed] и причина [why] для журнала. */
data class ClaimDecision(val allowed: Boolean, val why: String)

/**
 * Фоновый путь (блокировка после загрузки или обновления, перерасчёт блокировки службой, перезапуск службы системой)
 * хочет поднять свой VPN. [handedOver] — отметка передачи ([HandOverMark]); [otherVpn] — работает VPN другого
 * приложения (null — неизвестно или не проверялось: у службы со своим интерфейсом видимая сеть VPN может быть её).
 */
fun backgroundClaim(handedOver: Boolean, otherVpn: Boolean?): ClaimDecision = when {
    handedOver -> ClaimDecision(
        false, "the vpn was handed over to another app: tayra does not take it back by itself (vpn prepare would), " +
            "the user connects when needed",
    )
    otherVpn == true -> ClaimDecision(false, "another vpn app is on: tayra does not take the vpn from it")
    else -> ClaimDecision(true, "the vpn is not handed over")
}

/** Откуда пришло «Подключить» и снимает ли оно отметку передачи: да — пользователь сам просит VPN обратно. */
fun connectTakesBack(origin: String): Boolean = origin in USER_CONNECT_ORIGINS

/** Источники «Подключить» действием пользователя (TayraVpnService.connect): приложение, уведомление, плитка. */
val USER_CONNECT_ORIGINS = setOf("interface", "notification", "tile")

/**
 * Отметка «VPN передан другому приложению» (`noBackupFilesDir/vpn/handed_over.json`): ставит служба в `onRevoke`,
 * снимают действие пользователя, запуск постоянной VPN системой и перезагрузка. Файл, а не только память: служба после
 * передачи останавливается, а новая (интерфейс открыт, перезапуск системой) не должна забрать VPN, пересчитывая
 * блокировку. Не прочитать или испорчен — считается, что передачи нет (строка `warn`/`error`): тогда работает проверка
 * чужого VPN там, где она есть.
 */
class HandOverMark(private val file: TextFile, private val log: LogSink) {
    /** Когда VPN передан (мс эпохи); null — не передан. */
    fun at(): Long? {
        val text = try {
            file.read()
        } catch (e: java.io.IOException) {
            log("error", "hand-over mark is not readable (${e.javaClass.simpleName}): treated as not handed over")
            return null
        } ?: return null
        return try {
            JSONObject(text).getLong("at_ms")
        } catch (e: JSONException) {
            log("warn", "hand-over mark is damaged: treated as not handed over")
            null
        }
    }

    /** Поставить; не записалась — строка `error` (до перезапуска службы действует её память). */
    fun set(atMs: Long) {
        try {
            file.write(JSONObject().put("at_ms", atMs).toString())
        } catch (e: java.io.IOException) {
            log("error", "hand-over mark is not saved (${e.javaClass.simpleName}): a restarted service may take the vpn back for app blocking")
        }
    }

    /** Снять ([why] — для журнала); не было — ничего. Не удалилась — строка `error`. */
    fun clear(why: String) {
        val had = try {
            file.read() != null
        } catch (e: java.io.IOException) {
            true
        }
        if (!had) return
        if (file.delete()) {
            log("info", "hand-over mark cleared: $why")
        } else {
            log("error", "hand-over mark is not removed ($why): background paths keep leaving the vpn to the other app")
        }
    }

    companion object {
        fun file(context: Context): File = File(context.noBackupFilesDir, "vpn/handed_over.json")
    }
}

/**
 * Работает ли сейчас VPN другого приложения: есть сеть с транспортом VPN (ConnectivityManager). Звать там, где у
 * процесса нет своего интерфейса VPN (приёмники загрузки и обновления без работающей службы), иначе видна и своя сеть.
 * Android не ответил — null со строкой в журнале ([say]).
 */
@Suppress("DEPRECATION") // allNetworks: замены «все сети, кроме своей по умолчанию» без колбэка нет; приёмнику колбэк не нужен.
fun otherVpnActive(context: Context, say: (String, String) -> Unit): Boolean? {
    val cm = context.getSystemService(ConnectivityManager::class.java)
    if (cm == null) {
        say("warn", "no connectivity manager: cannot tell whether another vpn is on")
        return null
    }
    return try {
        cm.allNetworks.any { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
    } catch (e: RuntimeException) {
        say("warn", "networks are not readable (${e.javaClass.simpleName}): cannot tell whether another vpn is on")
        null
    }
}
