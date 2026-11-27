package com.tayravpn.app.vpn

import android.app.AlarmManager
import android.app.Application
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.RemoteException
import android.os.SystemClock
import android.util.Log
import com.tayravpn.app.R
import com.tayravpn.core.mobile.Mobile
import com.tayravpn.core.mobile.Platform
import com.tayravpn.core.mobile.Tunnel
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.lang.ref.WeakReference
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import kotlin.random.Random

/**
 * VPN-служба в отдельном процессе :vpn (AndroidManifest.xml): падение интерфейса не рвёт туннель.
 *
 * - **Лента** (Ф1-1, docs/03-storage-and-secrets.md): источник (адрес ленты с токеном устройства) передаёт интерфейс
 *   (MSG_SET_SOURCE), служба хранит его и ленты сама ([FeedStore], ключ Keystore), получает native-v1 по ETag
 *   ([FeedFetcher]) — перед подключением, раз в update_minutes ленты, пока подключено, и по просьбе интерфейса — и
 *   сообщает её интерфейсу (MSG_FEED). Подключиться служба может и без интерфейса: always-on и после перезагрузки —
 *   по сохранённой ленте.
 * - **Туннель** (Ф0-3): TUN по плану ядра (Mobile.tunPlan), tayra-core (Mobile.start), замер входа реальным
 *   HTTP-запросом через него (Tunnel.probe).
 * - **«Авто»** (Ф1-4, Ф2-5): правила — AutoSelector.kt; служба делает замеры и переключает вход (Tunnel.select), пишет
 *   журнал переключений ([SwitchJournal]) и уведомляет ([VpnNotifications]).
 *
 * Потоки: главный — автомат, подбор, таймеры, сообщения; tayra-core — запуск, смена входа, остановка; tayra-probe —
 * замеры (несколько сразу); tayra-feed — лента и её хранилище; tayra-keys — ключ WireGuard. Ответ фонового потока,
 * пришедший после отключения или нового подключения (другой [runId]), отбрасывается со строкой в журнале. Итог замены
 * туннеля сверяется ещё и с номером подключения ([connectionId], RunGuard.kt): отказ замены во время переподключения
 * виден как отказ, а не теряется (иначе служба осталась бы «включённой» без TUN — трафик мимо VPN).
 *
 * - **Сон телефона** (Ф1-1, PowerPolicy.kt): таймеры не будят телефон, экран выключен — проверки реже, после сна —
 *   просроченное сразу; «Проверять подключение во сне» — будильник AlarmManager и WakeLock на одну проверку.
 * - **Плитка** (VpnTileService.kt) — в том же процессе: состояние — [TileHub], нажатие — [tileToggle].
 *
 * Пока не проверено на телефоне (в плане): Doze и смена сети (Ф1-1, Ф1-14).
 */
class TayraVpnService : VpnService() {
    private val clients = mutableListOf<Messenger>()
    private val main = Handler(Looper.getMainLooper())
    private val messenger = Messenger(Handler(Looper.getMainLooper()) { msg -> onMessage(msg); true })
    private val machine = ConnectionStateMachine { onTransition(it) }
    private val params = AutoParams.DEFAULT

    private val core: ExecutorService = Executors.newSingleThreadExecutor { r -> Thread(r, "tayra-core") }
    private val keys: ExecutorService = Executors.newSingleThreadExecutor { r -> Thread(r, "tayra-keys") }
    private val feedThread: ExecutorService = Executors.newSingleThreadExecutor { r -> Thread(r, "tayra-feed") }
    private val logReader: ExecutorService = Executors.newSingleThreadExecutor { r -> Thread(r, "tayra-logread") }
    private val probeThreads: ExecutorService = Executors.newFixedThreadPool(params.probeParallel) { r -> Thread(r, "tayra-probe") }

    // Проверки блокировок (BlockChecks.kt): один набор за раз на своём потоке — замеры и подбор его не ждут.
    private val blockParams = BlockCheckParams.DEFAULT
    private val blockThread: ExecutorService = Executors.newSingleThreadExecutor { r -> Thread(r, "tayra-block") }
    private val blockLimiter = BlockCheckLimiter(blockParams)
    private val blockVerdicts = BlockVerdicts(blockParams)
    private val pendingReports by lazy {
        PendingBlockReports(PlainFile(File(noBackupFilesDir, "vpn/block_reports.json")), ::log, blockParams.maxPendingReports)
    }

    /** Последний итог проверок блокировки этого подключения (экран отказа): итог, вариант, когда; null — не было. */
    private var lastBlock: Triple<BlockCheckResult, Variant, Long>? = null

    /** Что из итогов проверок видит пользователь: один итог на отказ, «IP или порт» — при повторе (BlockNotices). */
    private val blockNotices = BlockNotices(blockParams)

    /**
     * Номер отказа для [blockNotices]: растёт, когда подключение приходит в устойчивое состояние (подключено, отказ,
     * выключено; onTransition). Проверки, начатые до этого, — итоги одного отказа (отказ проверки и подбор после него).
     */
    private var blockEpisode = 0L

    /** «Не определено», отложенное до конца отказа (BlockShow.Hold): показывается, если отказ кончится отказом VPN. */
    private var heldBlock: HeldBlock? = null

    private data class HeldBlock(val episode: Long, val result: BlockCheckResult, val variant: Variant, val at: Long)

    private val secrets by lazy { SecretStore(this) }
    private val wgKeys by lazy { WgKeys(secrets) }
    private val store by lazy { FeedStore(secrets, ::log) }
    // Срок хранения — из настроек службы: они загружены в onCreate, до первого обращения к журналу.
    private val journal by lazy {
        SwitchJournal(PlainFile(File(noBackupFilesDir, "vpn/switches.json")), ::log, settings.logRetentionDays)
    }
    private val notes by lazy { VpnNotifications(this, { settings.blockNotice }, ::log, { connectStep?.code }, { holdStatus }) }
    private val serviceLog by lazy { ServiceLog.shared(File(noBackupFilesDir, "vpn")) }
    private val fullProbes by lazy { FullProbeStore(PlainFile(File(noBackupFilesDir, "vpn/full_probe.json")), ::log) }
    private val networkProfiles by lazy { NetworkProfileStore(PlainFile(File(noBackupFilesDir, "vpn/network_profile.json")), ::log) }

    // Поток tayra-feed.
    private val fetcherAddresses = SubAddresses(System::currentTimeMillis, ::log)
    private val feedFetcher = FeedFetcher(fetcherAddresses, log = ::log)
    private val feedRoutes = FeedRoutes(feedFetcher, ::log)

    // «Мгновенные обновления» своим каналом (FeedWait.kt; docs/07, «Мгновенные обновления»): свой поток tayra-feed-wait,
    // запрос — через туннель (сеть процесса: пакет приложения всегда в TUN). Источник — последний, с которым поток ленты
    // запрашивал ленту.
    @Volatile private var waitSource: FeedSource? = null
    private val feedWaiter = FeedWaiter(
        UrlConnectionWaitHttp { url -> url.openConnection() as HttpURLConnection }, ::log,
        source = { waitSource }, base = { src, attempt -> fetcherAddresses.waitCandidate(src, attempt) },
        onSignal = { reason -> main.post { onWaitSignal(reason) } },
        onHealth = { ok -> main.post { onWaitHealth(ok) } },
    )
    /** Интервал опроса, о котором последний раз сказано в журнале (минуты); null — ещё не говорили. */
    private var pollMinutesLogged: Int? = null
    private var savedView: FeedView? = null
    private var savedLoaded = false

    // Поток tayra-core (tunnel читают и потоки замеров).
    @Volatile private var tunnel: Tunnel? = null
    private var tun: ParcelFileDescriptor? = null

    /** Блокирующий TUN (AppBlock.kt): поднят, пока VPN не подключён и есть что блокировать; [blockApplied] — его план. */
    private var blockTun: ParcelFileDescriptor? = null
    private var blockApplied: BlockPlan? = null

    /**
     * Держащий интерфейс VPN без туннеля при постоянной VPN (AlwaysOnHold.kt; поток core): пауза после «Отключить» или
     * подключение до TUN туннеля. [holdApplied] — его план.
     */
    private var holdTun: ParcelFileDescriptor? = null
    private var holdApplied: HoldPlan? = null

    /**
     * План блокировки по последней ленте (главный поток пишет, поток core читает в [stopTunnel]); [blockAllowed] —
     * блокирующий VPN можно поднять (разрешение VPN есть, система его не отозвала).
     */
    @Volatile private var blockPlanNow: BlockPlan? = null
    @Volatile private var blockAllowed = true

    /**
     * Сеть телефона под туннелем — лучшая сеть без VPN по мнению системы ([trackNetworks]): через неё ядро разрешает
     * адреса нод (Platform.resolve) и идёт лента мимо VPN. Сеть потеряна — null до следующей.
     */
    @Volatile private var underlying: Network? = null

    // Главный поток.
    /**
     * Номер прогона: ответы фоновых потоков другого номера отбрасываются (меняется и при переподключении). Пишет главный
     * поток; поток core читает, чтобы не запускать ядро отменённого подключения ([startTunnel]).
     */
    @Volatile private var runId = 0

    /** Номер подключения: меняется только при подключении и в конце подключения (RunGuard.kt). */
    private var connectionId = 0

    private fun ticket() = RunTicket(connectionId, runId)
    private var feed: FeedView? = null
    private var feedMeta = JSONObject().put("from_cache", false)

    /** Лента, на которой запущен туннель. */
    private var running: FeedView? = null
    private var current: String? = null

    /** Вариант до последнего перехода после отказа — для «Вернуть». */
    private var previous: String? = null
    private val probes = mutableMapOf<String, Probe>()
    private val guard = SwitchGuard(params)
    private var since = 0L
    private var foreground = false
    private var fullProbeBusy = false

    /** Отложенный разбросом полный замер после отказа ([selectSpreadMillis]); null — не ждёт. */
    private var selectSpreadTask: Runnable? = null
    private var waitingNetwork: (() -> Unit)? = null
    private val pendingFeedReplies = mutableListOf<Pair<Messenger, Int>>()

    /** Новая лента, пришедшая во время проверки или подбора: применяется после возврата в «подключено». */
    private var pendingApply: FeedView? = null

    /**
     * Итог применения новых настроек устройства работающим VPN (JSON для интерфейса, VpnIpc.KEY_VIEW «settings_apply»:
     * at, result — applied, pending, failed, code): экран настроек показывает «Настройки применены» (docs/07, «Лента в
     * службе»). null — с запуска службы такого не было.
     */
    private var settingsApply: JSONObject? = null

    /** Блокировка для интерфейса и уведомления (главный поток); null — блокировать нечего. */
    private var blockStatus: BlockStatus? = null

    /** Держащий интерфейс для экрана и уведомления (главный поток, AlwaysOnHold.kt); null — не держится. */
    private var holdStatus: HoldPlan? = null

    /**
     * VPN на паузе (главный поток): «Отключить» при постоянной VPN с включённой «Пауза вместо отключения» — источник
     * команды; null — не на паузе. Пауза держится и при смене плана блокировки приложений, снимается «Подключить».
     */
    private var pausedBy: String? = null

    /**
     * VPN передан другому приложению (onRevoke; AutoStart.kt): пока пользователь не подключит Tayra сам, служба не зовёт
     * `prepare` фоновыми путями (он забрал бы VPN у того приложения) и показывает «VPN передан другому приложению».
     * Хранится и в файле ([handOverMark]): новая служба после остановки не должна забрать VPN, пересчитывая блокировку.
     */
    private var handedOver = false
    private val handOverMark by lazy { HandOverMark(PlainFile(HandOverMark.file(this)), ::log) }
    private var blockProblemShown: String? = null
    private val blockMarker by lazy { BlockMarker(PlainFile(File(noBackupFilesDir, "vpn/block.json")), ::log) }

    private val checkTask = Runnable { check() }
    private val feedPollTask = Runnable { refreshFeed(null, 0, "poll") }
    private val networkTimeout = Runnable { networkWaitTimedOut() }

    // Сон телефона (PowerPolicy.kt). Главный поток, кроме [lastFeedAt] (пишет поток ленты).
    private val powerParams = PowerParams.DEFAULT
    private var powerState = PowerState.AWAKE
    private var powerReceiver: BroadcastReceiver? = null
    private val settingsStore by lazy { ServiceSettingsStore(PlainFile(File(noBackupFilesDir, "vpn/settings.json")), ::log) }

    /** Настройки службы: читаются из файла в onCreate (нет файла — значения по умолчанию записываются там же). */
    private lateinit var settings: ServiceSettings

    /** Последняя проверка текущего варианта и последний запрос ленты — по часам с учётом сна (elapsedRealtime). */
    private var lastCheckAt: Long? = null
    @Volatile private var lastFeedAt: Long? = null

    /** Будильник «Проверять подключение во сне» поставлен на это время (elapsedRealtime); null — не поставлен. */
    private var wakeAlarmAt: Long? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var wakeCheckPending = false
    private var wakeFeedPending = false

    /**
     * `Mobile.engines()` при запуске службы — для раздела «О приложении» (VpnIpc.MSG_ENGINES); null — ядро не
     * загрузилось.
     */
    private var enginesJson: String? = null

    override fun onCreate() {
        super.onCreate()
        serviceLog.installCrashHandler()
        // Ядро не загрузилось (нет libgojni.so под ABI телефона, сбой среды Go) — Error, а не Exception: без перехвата
        // служба падала бы при каждой привязке, и интерфейс видел бы только «служба не отвечает». Причина — в журнале.
        enginesJson = try {
            Mobile.engines()
        } catch (e: Throwable) {
            say("error", "tayra-core is not available: ${e.javaClass.simpleName}: ${e.message}")
            null
        }
        // Ядро не загрузилось — в строке журнала «unavailable», интерфейсу — ответ без движков (core_unavailable).
        val engines = enginesJson ?: "unavailable"
        val coreVersion = try {
            Mobile.version()
        } catch (e: Throwable) {
            "unavailable"
        }
        say("info", "vpn service created: process=${Application.getProcessName()} state=${machine.state.name()} " +
            "core=$coreVersion engines=$engines")
        // Значения по умолчанию службы — в журнал при запуске (правила проекта; docs/07-configuration.md).
        say("info", "core defaults: dns=$DNS_RESOLVER (default, decision D8) probe_url=$PROBE_URL (default) " +
            "probe_timeout_ms=$PROBE_TIMEOUT_MS (default) core_log_level=$CORE_LOG_LEVEL (default) " +
            "network_wait_s=${NETWORK_WAIT_MS / 1000} (default) connect_feed_wait_ms=$CONNECT_FEED_WAIT_MS (default)")
        say("info", "auto defaults: ${params.describe()} (default)")
        say("info", "reconnect defaults: ${reconnectParams.describe()} (default)")
        say("info", "power defaults: ${powerParams.describe()} (default)")
        say("info", "block check defaults: ${blockParams.describe()} (default)")
        say("info", "notice defaults: ${NoticeRules.describe()} (default)")
        say("info", "instant updates defaults: ${FeedWaitParams.describe()} (default)")
        // FCM в сборку не входит (docs/02, «Push через Google»): мгновенные обновления — своим каналом, пока VPN подключён.
        say("info", "push off: no FCM in this build (GPL-3.0, docs/02): instant updates use the panel channel while the vpn is connected")
        settings = settingsStore.load()
        serviceLog.setRetentionDays(settings.logRetentionDays)
        handOverMark.at()?.let { at ->
            handedOver = true
            say("info", "the vpn was handed over to another app ${(System.currentTimeMillis() - at) / 60_000} min ago: " +
                "tayra leaves it there until the user connects")
        }
        live = WeakReference(this)
        TileHub.publish(machine.state)
        logLeakProtection("service created")
        trackPower()
        trackNetworks()
        feedThread.go {
            val v = loadSaved()
            main.post {
                if (feed == null && v != null) {
                    feed = v
                    feedMeta = JSONObject().put("from_cache", true).put("fetched_at", savedAt)
                    pushFeed(0)
                }
                settleBlocking("service created")
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder? =
        if (intent?.action == VpnIpc.ACTION_BIND_CONTROL) messenger.binder else super.onBind(intent)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            // Система запускает always-on VPN (и после перезагрузки) этим действием; интерфейса может не быть.
            SERVICE_INTERFACE -> {
                startForegroundNow()
                logLeakProtection("started by the system")
                // Android сам дал VPN Tayra (постоянная VPN): передачи другому приложению больше нет.
                takeBack("android started tayra as the always-on vpn")
                val s = machine.state
                if (s == VpnState.Disconnected || s is VpnState.Failed) {
                    pausedBy?.let { say("info", "started by the system while paused (by $it): the pause ends, always-on connects") }
                    say("info", "started by the system (always-on vpn or after a reboot): connecting with the saved feed")
                    connect(ALWAYS_ON)
                } else {
                    say("info", "started by the system while ${s.name()}: nothing to do")
                }
            }
            ACTION_FOREGROUND -> {
                // startForegroundService из connect приходит позже: «Отключить» сразу после «Подключить» успевает
                // раньше. startForeground нужен всё равно (иначе Android завершит службу), затем передний план снимается.
                startForegroundNow()
                if (foregroundStartIsLate(machine.state, blockWanted = blockAllowed && blockPlanNow != null || holdWanted())) {
                    say("info", "foreground start arrived after the stop (${machine.state.name()}): the status notification is removed")
                    stopForegroundNow()
                }
            }
            // Блокировка после перезагрузки, обновления приложения или перезапуска процесса системой (BootReceiver,
            // START_STICKY): передний план сразу, затем план по сохранённой ленте; блокировать нечего — передний план
            // снимается.
            ACTION_BLOCK, null -> {
                startForegroundNow()
                say("info", "started for app blocking (${intent?.action ?: "restarted by the system"})")
                feedThread.go {
                    val v = loadSaved()
                    main.post {
                        if (feed == null && v != null) feed = v
                        settleBlocking("started for app blocking")
                        val st = machine.state
                        if (blockPlanNow == null && (st == VpnState.Disconnected || st is VpnState.Failed)) stopForegroundNow()
                    }
                }
                return START_STICKY
            }
            // Приложение обновлено, перед установкой VPN был включён (PackageReplacedReceiver, AfterUpdate.kt): как always-on —
            // передний план сразу (startForegroundService) и подключение по сохранённой ленте, если ещё не подключено.
            ACTION_RESTORE_AFTER_UPDATE -> {
                startForegroundNow()
                val s = machine.state
                if (s == VpnState.Disconnected || s is VpnState.Failed) {
                    say("info", "started after the app update: connecting with the saved feed")
                    connect("after-update")
                } else {
                    say("info", "started after the app update while ${s.name()}: nothing to do (always-on started it first)")
                    // Уже подключено — уведомление обновления «подключается снова» сразу становится «снова подключён».
                    if (s is VpnState.Connected) notes.settle(NoticeEvent.VPN_CONNECTED)
                }
            }
            // «Подключаться при включении телефона» (BootReceiver, AutoStart.kt): передний план сразу (startForegroundService),
            // затем — по сохранённой ленте и источнику: блокировка (если нужна), потом подключение, как «Подключить».
            ACTION_CONNECT_ON_BOOT -> {
                startForegroundNow()
                say("info", "started to connect on boot (${ServiceSettings.KEY_CONNECT_ON_BOOT}=${settings.connectOnBoot})")
                feedThread.go {
                    val v = loadSaved()
                    val signedIn = try {
                        store.source() != null
                    } catch (e: Throwable) {
                        say("error", "connect on boot: the sign-in is not readable: treated as signed out", e)
                        false
                    }
                    main.post { connectOnBoot(v, signedIn) }
                }
            }
            ACTION_REVERT -> revert("notification")
            // Кнопки постоянного уведомления (VpnNotifications.status): те же события, что у кнопки в приложении.
            ACTION_DISCONNECT -> disconnect("notification")
            ACTION_CONNECT -> connect("notification")
            // Плитка, когда службы в процессе ещё нет (VpnTileService): она запускает её startForegroundService —
            // передний план сразу, иначе Android завершит службу; не подключилось сразу — передний план снимается.
            ACTION_TILE_CONNECT -> {
                startForegroundNow()
                connect("tile")
                val s = machine.state
                if (s == VpnState.Disconnected || s is VpnState.Failed) stopForegroundNow()
            }
            else -> {
                say("warn", "start command ignored: action=${intent?.action}")
                if (!foreground) stopSelf(startId)
            }
        }
        // Перезапуск системой без Intent не нужен: always-on запускает службу сама (SERVICE_INTERFACE).
        return START_NOT_STICKY
    }

    /**
     * Система отдала VPN другому приложению (или Tayra выключили в настройках VPN Android): это передача, а не отказ
     * (AutoStart.kt). Служба останавливает туннель и сама не переподключается — иначе Tayra и другое приложение забирали
     * бы VPN друг у друга; ставит отметку передачи ([handOverMark]), показывает «VPN передан другому приложению» с
     * «Подключить» (экран, уведомление) и пишет причину в журнал. Блокирующий VPN тоже снят — это сказано в том же
     * уведомлении и на экране (AppBlock.kt, ограничения Android).
     */
    override fun onRevoke() {
        val a = alwaysOnNow()
        val blocking = blockPlanNow != null
        say("warn", "vpn revoked by the system in state ${machine.state.name()} (always_on=${a.alwaysOn} lockdown=${a.lockdown}): " +
            "another vpn app took the vpn or tayra was turned off in the android vpn settings; handed over: tayra does not " +
            "reconnect by itself until the user connects")
        handedOver = true
        handOverMark.set(System.currentTimeMillis())
        blockAllowed = false
        if (blockPlanNow != null) {
            say("warn", "vpn revoked by the system: app blocking stops too (another vpn or tayra turned off in settings)")
            // Уведомление о передаче уже говорит, что блокировка не действует: второго («блокировка не действует») не нужно.
            blockProblemShown = BlockProblems.REVOKED
            onBlock(blockStatusOf(blockPlanNow!!, active = false, apps = 0, problem = BlockProblems.REVOKED))
        }
        alwaysOnGapLine(a, "vpn revoked by the system")?.let { say("warn", it) }
        pausedBy = null
        machine.handle(VpnEvent.Revoked)
        endRun()
        core.go { stopTunnel(null) }
        notes.handedOver(blocking)
        stopForegroundNow()
        // Состояние «не подключено» могло не измениться (VPN держал только блокировку или паузу): отметка — интерфейсу.
        pushState()
        super.onRevoke()
    }

    /** VPN снова у Tayra ([why]: пользователь подключил, Android запустил постоянную VPN): отметка передачи снимается. */
    private fun takeBack(why: String) {
        if (!handedOver) return
        handedOver = false
        handOverMark.clear(why)
        say("info", "the vpn is tayra's again: $why")
        pushState()
    }

    /**
     * Главный поток: подключение после загрузки (ACTION_CONNECT_ON_BOOT; AutoStart.kt). Разрешение VPN и чужой VPN
     * проверил BootReceiver; здесь — вход ([signedIn]) и сохранённая лента ([saved]). Блокировка приложений (если нужна) —
     * раньше подключения: подключение начинается при поднятом блокирующем VPN, как «Подключить» при работающей блокировке.
     * Уже подключается или подключено (Android раньше запустил постоянную VPN) — ничего: настройка дублирует её, это не
     * ошибка. Не подключаемся — строка в журнале и уведомление «Tayra не подключилась при включении телефона».
     */
    private fun connectOnBoot(saved: FeedView?, signedIn: Boolean) {
        if (feed == null && saved != null) feed = saved
        val s = machine.state
        if (s != VpnState.Disconnected && s !is VpnState.Failed) {
            say("info", "connect on boot while ${s.name()}: nothing to do (android started tayra as the always-on vpn first; " +
                "connect on boot only duplicates it)")
            return
        }
        settleBlocking("a reboot")
        val problem = bootConnectProblem(signedIn, saved != null)
        if (problem != null) {
            say("warn", "connect on boot: not connecting ($problem): " +
                if (problem == AutoStartCodes.SIGNED_OUT) "no feed source (not signed in)" else "no saved feed to connect with")
            notes.bootNotConnected(problem)
            stopForegroundNow()
            return
        }
        say("info", "connect on boot: connecting with the saved feed, as \"connect\" does")
        connect("boot")
    }

    override fun onDestroy() {
        say("info", "vpn service destroyed: state=${machine.state.name()} clients=${clients.size}")
        if (holdStatus != null || machine.state.let { it != VpnState.Disconnected && it !is VpnState.Failed }) {
            alwaysOnGapLine(alwaysOnNow(), "the vpn service ends")?.let { say("warn", it) }
        }
        endRun()
        untrackPower()
        if (live?.get() === this) live = null
        // Службы больше нет — VPN не работает: плитка «не подключено».
        TileHub.publish(VpnState.Disconnected)
        // Повтор постоянного уведомления (StatusNotice) после конца службы вернул бы его без службы — снять.
        notes.statusRemoved()
        core.go { stopTunnel(null) }
        core.shutdown()
        keys.shutdown()
        feedThread.shutdown()
        logReader.shutdown()
        probeThreads.shutdown()
        blockThread.shutdownNow()
        untrackNetworks()
        super.onDestroy()
    }

    private fun onMessage(msg: Message) {
        when (msg.what) {
            VpnIpc.MSG_REGISTER -> msg.replyTo?.let { client ->
                clients += client
                send(client, VpnIpc.stateMessage(machine.state, view().toString()))
                send(client, VpnIpc.feedMessage(0, feed?.body, feedMeta.toString()))
                // Приложение открыто: уведомления «откройте приложение» своё дело сделали (NoticeRules.kt).
                notes.settle(NoticeEvent.APP_OPENED)
                recheckPause("the app is open")
            } ?: say("warn", "register without replyTo ignored")
            VpnIpc.MSG_UNREGISTER -> clients.remove(msg.replyTo)
            VpnIpc.MSG_CONNECT -> connect("interface")
            VpnIpc.MSG_DISCONNECT -> disconnect("interface")
            VpnIpc.MSG_WG_KEY -> wgKey(msg)
            VpnIpc.MSG_SET_SOURCE -> setSource(msg.data.getString(VpnIpc.KEY_SOURCE))
            VpnIpc.MSG_CLEAR_SOURCE -> clearSource()
            VpnIpc.MSG_REFRESH_FEED -> refreshFeed(msg.replyTo, msg.arg1, "interface")
            VpnIpc.MSG_HAND_FEED -> handFeed(
                msg.replyTo, msg.arg1, msg.data.getByteArray(VpnIpc.KEY_FEED), msg.data.getString(VpnIpc.KEY_ETAG),
            )
            VpnIpc.MSG_CONNECT_FAILED -> interfaceConnectFailed(msg.data.getString(VpnIpc.KEY_ERROR))
            VpnIpc.MSG_PROBE_ALL -> probeAll()
            VpnIpc.MSG_REVERT -> revert("interface")
            VpnIpc.MSG_NOTICE_OPENED -> notes.opened(msg.data.getInt(VpnIpc.KEY_NOTICE_ID), msg.data.getString(VpnIpc.KEY_NOTICE_KIND))
            VpnIpc.MSG_SET_SETTINGS -> setSettings(msg.data.getString(VpnIpc.KEY_SETTINGS))
            VpnIpc.MSG_LEAK_STATE -> msg.replyTo?.let { c ->
                send(c, VpnIpc.leakStateReply(msg.arg1, leakProtection()?.toString()))
                recheckPause("the app asked for the always-on state")
            } ?: say("warn", "leak protection request without replyTo ignored")
            VpnIpc.MSG_ENGINES -> msg.replyTo?.let { c -> send(c, VpnIpc.enginesReply(msg.arg1, enginesJson)) }
                ?: say("warn", "engines request without replyTo ignored")
            VpnIpc.MSG_BLOCK_REPORTS -> msg.replyTo?.let { c ->
                send(c, VpnIpc.blockReportsReply(msg.arg1, JSONArray(pendingReports.list().map { it.toJson() }).toString()))
            } ?: say("warn", "block reports request without replyTo ignored")
            VpnIpc.MSG_ACK_BLOCK_REPORTS -> ackBlockReports(msg.data.getString(VpnIpc.KEY_IDS))
            VpnIpc.MSG_SERVICE_LOG -> msg.replyTo?.let { c -> replyServiceLog(c, msg.arg1) }
                ?: say("warn", "service log request without replyTo ignored")
            VpnIpc.MSG_SWITCH_LOG -> msg.replyTo?.let { c ->
                send(c, VpnIpc.switchLogReply(msg.arg1, JSONArray(journal.list().map { it.toJson() }).toString()))
            } ?: say("warn", "switch log request without replyTo ignored")
            else -> say("warn", "unknown message ${msg.what} ignored")
        }
    }

    /**
     * MSG_SERVICE_LOG: журнал службы для выгрузки — из памяти («Не хранить») или из файла (срок в днях), сжатый, на
     * потоке tayra-logread (чтение файла и сжатие не держат главный поток).
     */
    private fun replyServiceLog(c: Messenger, id: Int) {
        logReader.go {
            val memory = serviceLog.inMemory
            val lines = if (memory) {
                serviceLog.memoryTail()
            } else {
                try {
                    ServiceLog.readTail(File(noBackupFilesDir, "vpn"), maxOf(1, settings.logRetentionDays))
                } catch (e: IOException) {
                    say("error", "service log is not readable for the interface", e)
                    listOf("service log is not readable: ${e.javaClass.simpleName}")
                }
            }
            val gz = VpnIpc.gzipLines(lines)
            main.post { send(c, VpnIpc.serviceLogReply(id, gz, if (memory) "memory" else "file")) }
        }
    }

    /**
     * Задача фоновому потоку. Служба уже остановлена (поток закрыт) — задача не выполняется, строка в журнале: ответ
     * пришёл после onDestroy, делать с ним нечего.
     */
    private fun ExecutorService.go(task: () -> Unit) {
        try {
            execute(task)
        } catch (e: RejectedExecutionException) {
            say("warn", "background task after the service stopped is skipped: $e")
        }
    }

    private fun log(level: String, message: String) = say(level, message)

    /** Строка журнала службы: logcat и файл службы ([ServiceLog]) — его видит выгрузка журнала для поддержки. */
    private fun say(level: String, message: String, e: Throwable? = null) {
        when (level) {
            "error" -> Log.e(TAG, message, e)
            "warn" -> Log.w(TAG, message, e)
            else -> Log.i(TAG, message, e)
        }
        // Текст исключения может содержать адрес: в файл — после Redact (вид и errno видны, адреса — нет).
        serviceLog.write(level, TAG, if (e == null) message else "$message: ${Redact.exception(e)}")
    }

    // ---------- Лента ----------

    @Volatile private var savedAt: Long? = null

    /** Поток ленты: сохранённая последняя лента (одна расшифровка за жизнь процесса). */
    private fun loadSaved(): FeedView? {
        if (savedLoaded) return savedView
        savedLoaded = true
        val src = store.source()
        val f = store.last(src?.deviceId) ?: return null
        savedView = inspect(f.body, f.etag, "saved")
        savedAt = f.atMillis
        if (savedView != null) say("info", "saved feed loaded: ${savedView!!.variants.size} endpoints")
        return savedView
    }

    /** Сводка ядра; лента не разбирается — null с кодом в журнале (такую ленту не сохраняем и не запускаем). */
    private fun inspect(body: ByteArray, etag: String?, what: String): FeedView? = try {
        val v = FeedView.parse(body, etag, Mobile.inspectFeed(body), ::log)
        for (n in v.notices) say("warn", "$what feed: $n")
        v
    } catch (e: Throwable) {
        say("error", "$what feed is not usable: code=${coreErrorCode(e.message)}")
        null
    }

    private class FeedOutcome(val view: FeedView?, val changed: Boolean, val code: String?, val clientUpdate: Int?, val viaReserve: Boolean)

    /**
     * Поток ленты: запрос по ETag сохранённой. Путь — [FeedRoutes] (docs/07, «Лента в службе»): через сеть под
     * туннелем; её нет или она отказала сокетам без туннеля — через сеть процесса по умолчанию (прямой путь); не дошёл
     * мимо VPN при поднятом туннеле — через туннель (пакет приложения в TUN). Каждый переход — строка в журнале.
     */
    private fun fetchNow(why: String): FeedOutcome {
        lastFeedAt = SystemClock.elapsedRealtime()
        val saved = loadSaved()
        val src = store.source()
            ?: return FeedOutcome(saved, false, FEED_SOURCE_MISSING, null, false).also {
                say("warn", "feed is not requested ($why): no feed source from the interface yet")
            }
        waitSource = src
        // Сеть берётся один раз на запрос: потеря сети посреди перебора не переводит оставшиеся адреса на другой путь
        // молча — после отказа решает FeedRoutes (со строкой в журнале).
        val net = underlying
        val bound = net?.let { n -> UrlConnectionFeedHttp { url -> n.openConnection(url) as HttpURLConnection } }
        val default = UrlConnectionFeedHttp { url -> url.openConnection() as HttpURLConnection }
        val r = feedRoutes.fetch(src, saved?.etag, bound, default, tunnelUp = tunnel != null)
        val reserve = fetcherAddresses.usingReserve
        return when (r) {
            FeedFetch.NotModified -> {
                // Опрос раз в минуту строк не пишет; сигнал канала — пишет: видно, что он сработал и чем кончился.
                if (why == "push") say("info", "feed checked (push): not modified")
                FeedOutcome(saved, false, null, null, reserve)
            }
            is FeedFetch.Failed -> {
                say("warn", "feed not refreshed ($why): ${r.code}: ${r.reason}")
                FeedOutcome(saved, false, r.code, null, reserve)
            }
            is FeedFetch.Updated -> accept(src, r.body, r.etag, "new", why)
                ?.let { FeedOutcome(it, true, null, r.clientUpdate, reserve) }
                ?: FeedOutcome(saved, false, FeedFetch.RESPONSE_INVALID, r.clientUpdate, reserve)
        }
    }

    /** Поток ленты: новая лента разобрана и сохранена; не разбирается — null (код — в журнале, [inspect]). */
    private fun accept(src: FeedSource, body: ByteArray, etag: String?, what: String, why: String): FeedView? {
        val v = inspect(body, etag, what) ?: return null
        val now = System.currentTimeMillis()
        try {
            store.saveLast(StoredFeed(src.deviceId, body, etag, now))
        } catch (e: Throwable) {
            // Не сохранилась — работает до перезапуска службы; без панели после него подключиться будет не по чему.
            say("error", "feed is not saved: it works until the service restarts", e)
        }
        savedView = v
        savedAt = now
        say("info", "native-v1 feed ($why): ${v.variants.size} endpoints, protocol ${v.choice.protocol}, " +
            "place ${if (v.choice.placeAuto) "auto" else "chosen"}")
        return v
    }

    /**
     * Лента от интерфейса (VpnHostApi.handFeed, docs/07, «Лента в службе»): служба свою не получила, а интерфейс взял
     * её своим клиентом API. Явный запасной путь «Подключить» — строка `warn` в журнале; лента проверяется и
     * сохраняется так же, как полученная службой. Ответ — MSG_FEED с номером запроса.
     */
    private fun handFeed(replyTo: Messenger?, id: Int, body: ByteArray?, etag: String?) {
        if (replyTo != null) pendingFeedReplies += replyTo to id
        if (body == null) {
            say("warn", "feed from the interface without a body ignored")
            main.post { onFeed(FeedOutcome(feed, false, FeedFetch.RESPONSE_INVALID, null, false)) }
            return
        }
        feedThread.go {
            val saved = loadSaved()
            val src = store.source()
            val o = if (src == null) {
                say("warn", "feed from the interface ignored: no feed source from the interface yet")
                FeedOutcome(saved, false, FEED_SOURCE_MISSING, null, false)
            } else {
                say("warn", "feed handed over by the interface (the service did not get it itself): checking and saving it")
                accept(src, body, etag, "interface", "handed over by the interface")
                    ?.let { FeedOutcome(it, true, null, null, false) }
                    ?: FeedOutcome(saved, false, FeedFetch.RESPONSE_INVALID, null, false)
            }
            main.post { onFeed(o) }
        }
    }

    private fun refreshFeed(replyTo: Messenger?, id: Int, why: String) {
        if (replyTo != null) pendingFeedReplies += replyTo to id
        if (why == "poll") main.removeCallbacks(feedPollTask)
        feedThread.go {
            val o = fetchNow(why)
            main.post { onFeed(o) }
        }
    }

    /** [applyWhileConnected] false — эта лента сейчас запускает подключение (connectFeedArrived), «новой» она не считается. */
    private fun onFeed(o: FeedOutcome, applyWhileConnected: Boolean = true) {
        if (wakeFeedPending) {
            wakeFeedPending = false
            releaseWakeIfDone()
        }
        o.view?.let { feed = it }
        // from_cache — панель в этом запросе ленту не подтвердила (не ответила или отказала): показана сохранённая.
        feedMeta = JSONObject()
            .put("from_cache", o.code != null && o.view != null)
            .put("via_reserve", o.viaReserve)
            .also { m ->
                o.view?.etag?.let { m.put("etag", it) }
                savedAt?.let { m.put("fetched_at", it) }
                o.code?.let { m.put("error", it) }
                o.clientUpdate?.let { m.put("client_update", it) }
            }
        val replies = pendingFeedReplies.toList()
        pendingFeedReplies.clear()
        for ((c, id) in replies) send(c, VpnIpc.feedMessage(id, feed?.body, feedMeta.toString()))
        if (o.changed) pushFeed(0, except = replies.map { it.first })
        val v = o.view
        if (o.changed && v != null && applyWhileConnected) applyFeedWhileConnected(v)
        val st = machine.state
        if (st == VpnState.Disconnected || st is VpnState.Failed) settleBlocking("feed")
        if (machine.state is VpnState.Connected || machine.state is VpnState.Checking) scheduleFeedPoll()
        // Канал, который ждал новой ленты (настройка выключена, устройства не было), пробует снова.
        feedWaiter.kick()
    }

    /**
     * Сигнал канала «лента могла измениться» (FeedWait.kt): лента — сразу, по ETag (304, если на деле ничего не
     * изменилось), применяется без переподключения, как при опросе ([onFeed]).
     */
    private fun onWaitSignal(reason: String) {
        val st = machine.state
        if (st !is VpnState.Connected && st !is VpnState.Checking) {
            say("info", "instant updates: change signal ($reason) in state ${st.name()}: ignored, the feed is requested on connect")
            return
        }
        say("info", "instant updates: the panel signals a change ($reason): requesting the feed")
        feedThread.go {
            val o = fetchNow("push")
            main.post { onFeed(o) }
        }
    }

    /** Канал заработал или перестал: опрос — заново с новым интервалом ([pollMinutes]). */
    private fun onWaitHealth(ok: Boolean) {
        val st = machine.state
        if (st is VpnState.Connected || st is VpnState.Checking) scheduleFeedPoll()
    }

    /**
     * Интервал опроса ленты: пока канал «Мгновенных обновлений» работает — не чаще [FeedWaitParams.POLL_WITH_WAIT_MINUTES]
     * (изменения приходят сигналом), иначе — `update_minutes` ленты.
     */
    private fun pollMinutes(v: FeedView): Int =
        if (feedWaiter.healthy) maxOf(v.updateMinutes, FeedWaitParams.POLL_WITH_WAIT_MINUTES) else v.updateMinutes

    private fun pushFeed(id: Int, except: List<Messenger> = emptyList()) {
        for (c in clients.toList()) if (c !in except) send(c, VpnIpc.feedMessage(id, feed?.body, feedMeta.toString()))
    }

    private fun scheduleFeedPoll() {
        val v = running ?: return
        feedWaiter.start()
        main.removeCallbacks(feedPollTask)
        val minutes = pollMinutes(v)
        if (minutes != pollMinutesLogged) {
            pollMinutesLogged = minutes
            say("info", if (minutes != v.updateMinutes) {
                "feed poll: every $minutes min while instant updates work (feed update_minutes=${v.updateMinutes})"
            } else {
                "feed poll: every $minutes min (feed update_minutes; instant updates are not working now)"
            })
        }
        main.postDelayed(feedPollTask, minutes * 60_000L)
    }

    private fun setSource(json: String?) {
        if (json == null) {
            say("warn", "set source without a source ignored")
            return
        }
        val src = try {
            FeedSource.fromJson(JSONObject(json))
        } catch (e: Throwable) {
            say("error", "feed source from the interface is not valid (${e.javaClass.simpleName}): ignored")
            return
        }
        feedThread.go {
            val changed = try {
                store.setSource(src)
            } catch (e: Throwable) {
                say("error", "feed source is not saved: the feed cannot be fetched without the interface", e)
                return@go
            }
            if (changed) {
                savedLoaded = false
                savedView = null
                val o = fetchNow("new source")
                main.post { onFeed(o) }
            }
        }
    }

    private fun clearSource() {
        waitSource = null
        val s = machine.state
        if (s != VpnState.Disconnected && s !is VpnState.Failed) {
            say("info", "feed source cleared (signed out or device removed): the vpn is turned off")
            disconnect(SIGN_OUT)
        }
        feedThread.go {
            try {
                store.clear()
            } catch (e: Throwable) {
                say("error", "saved feeds are not removed", e)
            }
            savedView = null
            savedLoaded = true
            savedAt = null
            main.post {
                feed = null
                feedMeta = JSONObject().put("from_cache", false)
                pushFeed(0)
            }
        }
    }

    // ---------- Подключение ----------

    private fun connect(origin: String) {
        // VPN передан другому приложению: забрать его обратно может только пользователь («Подключить» в приложении,
        // уведомлении, на плитке) или сам Android (постоянная VPN). Автоматическое подключение (после обновления) его не
        // трогает: `prepare` ниже молча забрал бы VPN у того приложения (AutoStart.kt).
        if (handedOver && !connectTakesBack(origin) && origin != ALWAYS_ON) {
            say("warn", "connect by $origin ignored: ${backgroundClaim(handedOver = true, otherVpn = null).why}")
            return
        }
        if (!machine.handle(VpnEvent.ConnectRequested).accepted) return
        if (prepare(this) != null) {
            // Разрешение запрашивает интерфейс (VpnHostApi.requestPermission) до «Подключить»; его нет — отказ с действием.
            // Без интерфейса (уведомление, плитка, загрузка) окна Android нет: уведомление просит открыть приложение.
            say("warn", "connect by $origin: no vpn permission (vpn prepare asks for the android dialog): the app has to ask")
            machine.handle(VpnEvent.PermissionDenied)
            if (origin != "interface") notes.failed(VpnErrorCodes.PERMISSION_DENIED, null)
            return
        }
        // prepare вернул null: Tayra — текущее VPN-приложение (Android переключил VPN на неё, если он был у другого).
        if (handedOver) takeBack("the user connects by $origin: android switched the vpn to tayra")
        if (!foreground) startSelfForeground()
        val r = ++runId
        connectionId++
        probes.clear()
        lastBlock = null
        say("info", "connect requested by $origin")
        holdWhileConnecting(origin)
        setConnectStep(ConnectStep.FEED)
        val queued = SystemClock.elapsedRealtime()
        feedThread.go {
            busyLog("tayra-feed", queued, "the connect feed request")
            // Сохранённая и последняя рабочая ленты — с диска (быстро); затем запрос ленты. Подключение ждёт его не дольше
            // CONNECT_FEED_WAIT_MS, если сохранённая лента есть (connectFeedTimedOut); нет — ждёт ответа.
            val saved = loadSaved()
            val working = try {
                store.working(store.source()?.deviceId)
            } catch (e: Throwable) {
                say("error", "last working feed is not readable", e)
                null
            }
            val workingView = working?.let { inspect(it.body, it.etag, "last working") }
            main.post { awaitConnectFeed(ConnectWait(r, saved, working?.endpoint, workingView)) }
            val at = SystemClock.elapsedRealtime()
            val o = fetchNow("connect")
            val took = SystemClock.elapsedRealtime() - at
            main.post { connectFeedArrived(r, o, took) }
        }
    }

    /**
     * Подключение [r] ждёт ленту перед запуском (VPN-system docs/19: лента по ETag перед подключением). [saved] —
     * сохранённая лента: с ней подключение начинается, если панель не ответила за [CONNECT_FEED_WAIT_MS].
     */
    private class ConnectWait(val r: Int, val saved: FeedView?, val lastWorking: String?, val workingView: FeedView?)

    private val connectFeed = ConnectFeedGate<ConnectWait>(CONNECT_FEED_WAIT_MS)
    private var connectFeedTimeout: Runnable? = null

    /** Главный поток: начало ожидания ленты — строка в журнале; есть сохранённая — срок [CONNECT_FEED_WAIT_MS]. */
    private fun awaitConnectFeed(w: ConnectWait) {
        if (w.r != runId || machine.state != VpnState.Connecting) return
        val wait = connectFeed.begin(w.r, w, hasSaved = w.saved != null)
        if (wait == null) {
            say("info", "connect: no saved feed: waiting for the panel to answer the feed request")
            return
        }
        say("info", "connect: requesting the feed: waiting up to $wait ms, then connecting with the saved one")
        val t = Runnable { connectFeedTimedOut(w.r) }
        connectFeedTimeout = t
        main.postDelayed(t, wait)
    }

    private fun cancelConnectFeedTimeout() {
        connectFeedTimeout?.let { main.removeCallbacks(it) }
        connectFeedTimeout = null
    }

    /**
     * Панель не ответила за [CONNECT_FEED_WAIT_MS] (полевой отчёт 0.1.5: запрос ленты держал подключение 20 с молча) —
     * явный запасной путь: подключение с сохранённой лентой, строка `warn`. Запрос не отменяется: пришла другая лента —
     * она применяется, когда VPN подключится (applyFeedWhileConnected, pendingApply).
     */
    private fun connectFeedTimedOut(r: Int) {
        connectFeedTimeout = null
        val w = connectFeed.timedOut(r) ?: return
        if (w.r != runId || machine.state != VpnState.Connecting) return
        val age = savedAt?.let { " (saved ${(System.currentTimeMillis() - it) / 60_000} min ago)" } ?: ""
        say("warn", "connect: the feed request did not answer in $CONNECT_FEED_WAIT_MS ms: connecting with the saved feed$age; " +
            "a new feed is applied once connected")
        startWith(w.r, w.saved, w.lastWorking, w.workingView)
    }

    /** Главный поток: ответ на запрос ленты подключения [r] за [took] мс — строка в журнале, затем запуск (если его ждали). */
    private fun connectFeedArrived(r: Int, o: FeedOutcome, took: Long) {
        val w = connectFeed.arrived(r)
        val result = when {
            o.code != null -> "failed (${o.code})"
            o.changed -> "new feed"
            else -> "not modified"
        }
        if (w == null || r != runId || machine.state != VpnState.Connecting) {
            if (r == runId && machine.state != VpnState.Disconnected && machine.state !is VpnState.Failed) {
                say("info", "connect: the feed request answered after $took ms: $result (the connection started with the saved feed)")
            } else {
                say("info", "connect: the feed request answered after $took ms: $result (that connection was stopped)")
            }
            onFeed(o)
            return
        }
        cancelConnectFeedTimeout()
        say("info", "connect: the feed request answered in $took ms: $result")
        // Эта лента и запускает подключение: применять её как «новую при поднятом туннеле» не нужно.
        onFeed(o, applyWhileConnected = false)
        if (o.code != null && o.view != null) {
            say("warn", "feed not refreshed before connecting (${o.code}): using the saved one")
        }
        startWith(r, o.view, w.lastWorking, w.workingView)
    }

    /** Шаг подключения для интерфейса и уведомления («Ждём сеть…», «Ищем адреса серверов…»); null — не подключаемся. */
    private enum class ConnectStep(val code: String) { FEED("feed"), NETWORK("network"), SERVERS("servers") }

    private var connectStep: ConnectStep? = null

    private fun setConnectStep(step: ConnectStep) {
        if (connectStep == step) return
        connectStep = step
        say("info", "connect step: ${step.code}")
        pushState()
    }

    /** Фоновый поток взял задачу через [queued] (elapsedRealtime) — дольше секунды ждал другую: строка в журнале. */
    private fun busyLog(thread: String, queued: Long, what: String) {
        val waited = SystemClock.elapsedRealtime() - queued
        if (waited >= SLOW_STEP_MS) say("warn", "$thread was busy for $waited ms before $what (another task ran)")
    }

    /**
     * Запуск на ленте [view]: последний работавший вход [lastWorking] — первым ([connectPlan]); ни один вариант не
     * ответил, а последняя рабочая лента [workingView] другая — одна попытка по ней (восстановление без панели,
     * VPN-system docs/19), строка в журнале.
     */
    private fun startWith(r: Int, view: FeedView?, lastWorking: String?, workingView: FeedView?) {
        if (r != runId || machine.state != VpnState.Connecting) return
        if (view == null) {
            say("warn", "connect without a native-v1 feed: none is saved and the panel did not give one")
            failConnect(SelectFailure(CoreCodes.FEED_MISSING, Action.RETRY), null)
            return
        }
        val plan = connectPlan(view.variants, lastWorking)
        if (plan == null) {
            val f = noneAllowedFailure(view.variants, view.choice)
            say("warn", "no endpoint of the device choice can start: ${f.code}")
            failConnect(f, null)
            return
        }
        withNetwork(r) { network ->
            // «Самый быстрый» при подключении (docs/07): свежий полный замер в этой сети — начать с заметно более
            // быстрого варианта, чем последний работавший. Решение и причина — в журнал всегда.
            val now = System.currentTimeMillis()
            val fresh = startByFreshProbe(view.variants, lastWorking, fullProbes.last(), now, networkId(), view.fingerprint,
                params, blockVerdicts.avoid(now))
            say("info", "auto at connect: ${fresh.why}")
            val chosen = fresh.start?.let { connectPlan(view.variants, it.key) } ?: plan
            val firstReason = if (fresh.start != null) connectReason(view.choice) else SwitchReason.CONNECT_LAST_WORKING
            setConnectStep(ConnectStep.SERVERS)
            val queued = SystemClock.elapsedRealtime()
            core.go {
                busyLog("tayra-core", queued, "the tunnel start")
                startTunnel(r, view, chosen, network, lastWorking, workingView, firstReason)
            }
        }
    }

    /**
     * Сеть под туннелем есть — сразу; нет (загрузка телефона, always-on) — ждём до [NETWORK_WAIT_MS]: строка до и
     * после ожидания (с длительностью), на экране — «Ждём сеть…».
     */
    private fun withNetwork(r: Int, then: (Underlying) -> Unit) {
        currentNetwork()?.let { then(it); return }
        say("info", "no network yet: waiting up to ${NETWORK_WAIT_MS / 1000} s")
        setConnectStep(ConnectStep.NETWORK)
        val since = SystemClock.elapsedRealtime()
        lateinit var attempt: () -> Unit
        attempt = {
            if (r == runId) {
                val n = currentNetwork()
                val waited = SystemClock.elapsedRealtime() - since
                if (n != null) {
                    say("info", "network appeared after $waited ms: connecting")
                    then(n)
                } else {
                    // Сеть есть, а её интерфейса ещё нет (LinkProperties придут следом, onNetworkInterface): ждём дальше
                    // в пределах того же срока — раньше ожидание здесь молча кончалось, и подключение висело.
                    say("info", "network appeared after $waited ms, its interface is not known yet: waiting on")
                    waitingNetwork = attempt
                    main.postDelayed(networkTimeout, maxOf(0L, NETWORK_WAIT_MS - waited))
                }
            }
        }
        waitingNetwork = attempt
        main.postDelayed(networkTimeout, NETWORK_WAIT_MS)
    }

    private fun networkWaitTimedOut() {
        if (waitingNetwork == null) return
        waitingNetwork = null
        say("warn", "no network in ${NETWORK_WAIT_MS / 1000} s: the connection is not started")
        failConnect(SelectFailure(CoreCodes.NETWORK_UNAVAILABLE, Action.RETRY), null)
    }

    /** Поток core: TUN → ядро; затем на главном — замеры. Любая ошибка — остановка всего и отказ с кодом. */
    private fun startTunnel(
        r: Int,
        view: FeedView,
        plan: ConnectPlan,
        network: Underlying,
        lastWorking: String?,
        workingView: FeedView?,
        firstReason: SwitchReason,
    ) {
        // Остановка во время запуска (endRun сменил номер): TUN и ядро отменённого подключения не поднимаются; уже
        // поднятые закрывает stopTunnel остановки — он в очереди core следом.
        fun cancelled(step: String): Boolean = (r != runId).also {
            if (it) say("info", "tunnel start cancelled before $step: the connection was stopped (its stop is queued)")
        }
        try {
            if (cancelled("the tun")) return
            val at = SystemClock.elapsedRealtime()
            val pfd = establish(view)
            tun = pfd
            if (cancelled("the core")) return
            tunnel = Mobile.start(pfd.fd, view.body, startOptions(plan.start.key, network).toString(), platform)
            // Ожидание дольше секунды — строкой: DNS имён нод и запуск движков (подробности — строки ядра выше).
            val took = SystemClock.elapsedRealtime() - at
            if (took >= SLOW_STEP_MS) say("info", "tunnel start took $took ms (tun, node names and engines: see the core lines above)")
            if (r != runId) {
                // Mobile.start не прерывается: остановка ждала его; ядро и TUN закроет её stopTunnel (блокирующий TUN — тоже он).
                say("info", "tunnel start finished after the stop: the queued stop closes the core and the tun")
                return
            }
            // VPN поднят: блокирующий и держащий TUN не нужны (новый TUN уже принял маршруты; блокируемых отклоняет ядро).
            closeBlock("the vpn tunnel is up")
            closeHold("the vpn tunnel is up")
            main.post {
                if (r != runId) {
                    say("info", "tunnel start of a stopped connection ignored: the queued stop closes it")
                    return@post
                }
                running = view
                current = plan.start.key
                machine.handle(VpnEvent.TunEstablished)
                afterStart(r, view, plan, lastWorking, workingView, firstReason)
            }
        } catch (e: Throwable) {
            val code = coreErrorCode(e.message)
            say("error", "tunnel start failed: code=$code", e)
            stopTunnel()
            // Подключение ещё не работало (Connecting): переподключения здесь не бывает, другой номер — только конец
            // подключения, его stopTunnel уже в очереди.
            main.post { if (r == runId) failConnect(SelectFailure(code, actionFor(code)), null, attempted = plan.start) }
        }
    }

    /** Поток core: TUN по плану ленты; прежний TUN закрывает вызывающий (после запуска нового ядра). */
    private fun establish(view: FeedView): ParcelFileDescriptor {
        val plan = JSONObject(Mobile.tunPlan(view.body))
        return buildTun(plan, lanBypassOf(view.body)) ?: throw CoreFailure(CoreCodes.TUN_ESTABLISH_FAILED, "VpnService.Builder.establish returned null")
    }

    private fun startOptions(endpoint: String, network: Underlying): JSONObject {
        val dir = File(cacheDir, "sing-box")
        if (!dir.isDirectory && !dir.mkdirs()) throw IOException("cannot create the sing-box cache dir")
        return JSONObject()
            .put("dns", DNS_RESOLVER)
            .put("endpoint", endpoint)
            // Ключ пира WireGuard/AmneziaWG устройства (WgKeys); нет — такие входы со статусом
            // wg_private_key_missing, остальные работают.
            .put("wg_private_key", wgPrivateKey())
            .put("cache_dir", dir.absolutePath)
            .put("network", JSONObject().put("name", network.name).put("index", network.index).put("type", network.type))
            .put("log_level", CORE_LOG_LEVEL)
            // Свой пакет всегда в VPN: правило «напрямую через Tayra» его не берёт (tunnel.Options.OwnPackage).
            .put("own_package", packageName)
    }

    /**
     * Главный поток: сначала [ConnectPlan.tryFirst] — последний работавший или, по свежему полному замеру, заметно более
     * быстрый ([firstReason]); не ответил или его нет — полный замер и самый быстрый.
     */
    private fun afterStart(
        r: Int,
        view: FeedView,
        plan: ConnectPlan,
        lastWorking: String?,
        workingView: FeedView?,
        firstReason: SwitchReason,
    ) {
        val first = plan.tryFirst
        // Протокол, последним работавший в этой сети, — им уровень 1 бюджета меряет ноды (BudgetedProbe).
        val lastProfile = networkProfiles.profileFor(networkId())
        // Полный замер в пределах бюджета и самый быстрый; [failed] — не ответивший первый: он не меряется снова, его нода
        // и место — первыми (сначала другие протоколы).
        val fastest = { failed: Variant? ->
            val run = BudgetedProbe(probeSet(view.variants).filter { it.key != failed?.key }, params, near = failed,
                lastProfile = lastProfile, avoid = blockVerdicts.avoid(System.currentTimeMillis()))
            fullProbe(r, run) { probed, answered ->
                // Только замеры этого подключения (прежние итоги не замеренных бюджетом входов не в счёт).
                val seen = run.results(probes) + listOfNotNull(failed?.let { f -> probes[f.key]?.let { f.key to it } })
                val total = probed + (if (failed != null) 1 else 0)
                val b = best(view.variants, seen, near = null, avoid = blockVerdicts.avoid(System.currentTimeMillis()))
                checkBlocked(blockCheckCandidates(view.variants, seen, lastWorking), "connect")
                if (b == null) {
                    if (workingView != null && workingView.fingerprint != view.fingerprint) {
                        say("warn", "no endpoint of the last feed answered: trying the last working feed once")
                        restartForConnect(r, workingView, lastWorking)
                    } else {
                        failConnect(noWorkingFailure(view.choice), null, total, answered, connectReason(view.choice))
                    }
                } else {
                    selectThen(r, b.key) { connected(r, b, connectReason(view.choice), total, answered) }
                }
            }
        }
        if (first == null) {
            fastest(null)
            return
        }
        probeOne(r, first.key) { p ->
            if (p.ok) {
                connected(r, first, firstReason, 1, 1)
                // Полный замер при включении (VPN-system docs/19) — для панели протоколов и правила «самый быстрый»;
                // подключение уже работает. Свежий полный замер этой сети, в котором подключённый ответил, —
                // переиспользуется (замера нет); иначе — в пределах бюджета, текущий замеряется ещё раз вместе с
                // остальными: сравнение — в одних условиях.
                val record = fullProbes.last()
                val reuse = reuseFreshProbe(record, System.currentTimeMillis(), networkId(), view.fingerprint, first.key, params)
                if (reuse.reuse && record != null) {
                    say("info", "auto at connect: full probe skipped: ${reuse.why}")
                    for ((k, rp) in record.probes()) probes.putIfAbsent(k, rp)
                    pushState()
                    return@probeOne
                }
                say("info", "auto at connect: full probe in the budget: ${reuse.why}")
                val run = BudgetedProbe(probeSet(view.variants), params, near = first, lastProfile = lastProfile,
                    avoid = blockVerdicts.avoid(System.currentTimeMillis()), must = first.key)
                fullProbe(r, run) { _, _ ->
                    judgeFaster(view, run.results(probes))
                    pushState()
                }
            } else {
                say("info", "first endpoint ${first.key} did not answer (${p.code}): full probe in the budget")
                // Проверки блокировки — параллельно с полным замером: подключение их не ждёт.
                checkBlocked(listOf(first.key), "connect")
                fastest(first)
            }
        }
    }

    /** Попытка по последней рабочей ленте после отказа всех вариантов новой: туннель — заново на ней. */
    private fun restartForConnect(r: Int, view: FeedView, lastWorking: String?) {
        val plan = connectPlan(view.variants, lastWorking)
        if (plan == null) {
            failConnect(noWorkingFailure(view.choice), null)
            return
        }
        val network = currentNetwork() ?: run {
            failConnect(SelectFailure(CoreCodes.NETWORK_UNAVAILABLE, Action.RETRY), null)
            return
        }
        val started = ticket()
        core.go {
            try {
                replaceTunnel(view, plan.start.key, network)
                main.post {
                    if (adoptedElsewhere(started, view, plan.start.key, "last working feed")) return@post
                    running = view
                    current = plan.start.key
                    probes.clear()
                    val run = BudgetedProbe(probeSet(view.variants), params, lastProfile = networkProfiles.profileFor(networkId()),
                        avoid = blockVerdicts.avoid(System.currentTimeMillis()))
                    fullProbe(r, run) { probed, answered ->
                        val b = best(view.variants, run.results(probes), near = null, avoid = blockVerdicts.avoid(System.currentTimeMillis()))
                        if (b == null) {
                            failConnect(noWorkingFailure(view.choice), null, probed, answered, connectReason(view.choice))
                        } else {
                            selectThen(r, b.key) { connected(r, b, connectReason(view.choice), probed, answered) }
                        }
                    }
                }
            } catch (e: Throwable) {
                val code = coreErrorCode(e.message)
                say("error", "tunnel restart on the last working feed failed: code=$code", e)
                stopTunnel()
                main.post { if (failureMustBeShown(replyFate(started, ticket()))) failConnect(SelectFailure(code, actionFor(code)), null) }
            }
        }
    }

    /** Поток core: новый TUN и ядро на ленте [view], затем — остановка прежних (пакеты мимо туннеля не уходят). */
    private fun replaceTunnel(view: FeedView, endpoint: String, network: Underlying) {
        val oldTunnel = tunnel
        val oldTun = tun
        val pfd = establish(view)
        val t = try {
            Mobile.start(pfd.fd, view.body, startOptions(endpoint, network).toString(), platform)
        } catch (e: Throwable) {
            pfd.close()
            throw e
        }
        tunnel = t
        tun = pfd
        oldTunnel?.let {
            try {
                it.close()
            } catch (e: Throwable) {
                say("warn", "previous tunnel close: ${e.message}")
            }
        }
        oldTun?.let {
            try {
                it.close()
            } catch (e: IOException) {
                say("warn", "previous tun close: $e")
            }
        }
    }

    /**
     * Итог успешной замены туннеля (поток core → главный), начатой при [started]: тот же прогон — false (вызывающий
     * продолжает как обычно). Подключение кончилось — true, итог не нужен. То же подключение, но было переподключение
     * (сеть сменилась, пока туннель заменялся) — туннель теперь этот: служба принимает его ленту [view] и вход [key]
     * (иначе считала бы текущими прежние), переподключение продолжается на нём; true.
     */
    private fun adoptedElsewhere(started: RunTicket, view: FeedView, key: String, what: String): Boolean {
        val fate = replyFate(started, ticket())
        if (fate == ReplyFate.CURRENT) return false
        if (replacementMustBeAdopted(fate)) {
            say("warn", "tunnel replaced on the $what while the network changed (${machine.state.name()}): it is the tunnel now")
            running = view
            current = key
            probes.clear()
            pushState()
        } else {
            say("info", "tunnel replacement of a finished connection ignored (its stop is queued)")
        }
        return true
    }

    /** Подключено к [v]: событие автомата, основной вариант, журнал, последний рабочий, таймеры. */
    private fun connected(r: Int, v: Variant, reason: SwitchReason, probed: Int, answered: Int) {
        if (r != runId) return
        val now = System.currentTimeMillis()
        when (machine.state) {
            VpnState.Probing -> {
                since = now
                machine.handle(VpnEvent.ProbeSucceeded(now))
            }
            VpnState.Selecting -> machine.handle(VpnEvent.SelectionSucceeded(since))
            else -> {
                say("warn", "connected to ${v.node}/${v.profile} in state ${machine.state.name()}: ignored")
                return
            }
        }
        current = v.key
        previous = null
        guard.reset(v.key)
        // Замер при подключении — тоже проверка текущего варианта (для просроченного после сна, PowerPolicy.kt).
        lastCheckAt = SystemClock.elapsedRealtime()
        journal.add(SwitchRecord(now, null, VariantRef.of(v), reason, probed, answered, probes[v.key]?.millis, SwitchRecord.OK))
        saveWorking(v.key)
        scheduleRegularCheck()
        scheduleFeedPoll()
        pushState()
    }

    private fun saveWorking(key: String) {
        val v = running ?: return
        rememberWorkingProfile(key)
        feedThread.go {
            try {
                val src = store.source() ?: return@go
                store.saveWorking(StoredFeed(src.deviceId, v.body, v.etag, System.currentTimeMillis(), key))
            } catch (e: Throwable) {
                say("error", "last working feed is not saved: the next connection starts with a full probe", e)
            }
        }
    }

    /**
     * Отказ подключения или подбора: туннель останавливается, отказ виден (состояние, уведомление, журнал).
     * [attempted] — вариант, с которым не удалось запустить туннель (для журнала переключений).
     */
    private fun failConnect(
        f: SelectFailure,
        from: Variant?,
        probed: Int = 0,
        answered: Int = 0,
        reason: SwitchReason? = null,
        attempted: Variant? = null,
    ) {
        val state = machine.state
        val event = when (state) {
            VpnState.Probing -> VpnEvent.ProbeFailed(f.code, f.action)
            VpnState.Selecting -> VpnEvent.SelectionFailed(f.code, f.action)
            else -> VpnEvent.EngineFailed(f.code, f.action)
        }
        // Неудачный подбор — тоже запись журнала переключений: с чего, сколько замерено и с каким кодом. Неудачная
        // попытка подключения без замеров (нет ленты, нет сети, туннель не запустился) — запись connect_failed.
        val r = reason ?: SwitchReason.CONNECT_FAILED.takeIf { state == VpnState.Connecting || state == VpnState.Probing }
        if (r != null) {
            journal.add(SwitchRecord(System.currentTimeMillis(), from?.let { VariantRef.of(it) }, attempted?.let { VariantRef.of(it) },
                r, probed, answered, null, f.code))
        }
        // После обновления итог подключения показывает уведомление обновления (onTransition → NoticeRules): второго
        // уведомления об отказе не нужно.
        val afterUpdate = notes.updateReconnecting()
        pausedBy = null
        // Отказ при постоянной VPN: интерфейс не держится (VPN не работает — это видно), Android показывает своё
        // предупреждение, а уведомление и экран — причину с кодом.
        if (!(blockAllowed && blockPlanNow != null)) {
            alwaysOnGapLine(alwaysOnNow(), "the connection failed: ${f.code}")?.let { say("warn", it) }
        }
        machine.handle(event)
        endRun()
        core.go { stopTunnel() }
        if (afterUpdate) {
            say("info", "connection failure (${f.code}) after the app update is shown in the update notification")
        } else {
            notes.failed(f.code, from ?: running?.variant(current))
        }
        settleBlocking("the vpn stopped")
        stopForegroundNow()
    }

    /**
     * Отказ «Подключить» в интерфейсе до команды службе (лента не получена и не передана, разрешение VPN не дано):
     * запись в журнал переключений — неудачные попытки видны там же, где удачные (docs/07, «Журнал переключений»).
     */
    private fun interfaceConnectFailed(code: String?) {
        if (code == null || !CODE_PATTERN.matches(code)) {
            say("warn", "connect failure from the interface without a valid code ignored")
            return
        }
        say("warn", "connect failed in the interface before the service was asked: code=$code")
        journal.add(SwitchRecord(System.currentTimeMillis(), null, null, SwitchReason.CONNECT_FAILED, 0, 0, null, code))
        pushState()
    }

    /**
     * «Отключить» ([origin]: interface, notification, tile, sign-out) — строка в журнале с источником. Постоянную VPN
     * Android после этого сам не поднимает (система запускает её при загрузке и обновлении приложения), а без интерфейса
     * Tayra показывает «Нет подключения к постоянной VPN». Поэтому при постоянной VPN и включённой «Пауза вместо
     * отключения» VPN встаёт на паузу ([pauseOnDisconnect], AlwaysOnHold.kt): интерфейс остаётся без туннеля, трафик идёт
     * напрямую (с «Блокировать соединения без VPN» — блокируется), пауза видна на экране и в уведомлении.
     */
    private fun disconnect(origin: String) {
        say("info", "disconnect requested by $origin in state ${machine.state.name()}")
        val t = machine.handle(VpnEvent.DisconnectRequested)
        if (t.accepted && machine.state == VpnState.Disconnecting) {
            endRun()
            val hold = pauseOnDisconnect(origin)
            core.go {
                stopTunnel(hold = hold)
                main.post {
                    machine.handle(VpnEvent.Stopped)
                    settleBlocking("disconnected")
                    stopForegroundNow()
                }
            }
        } else if (t.accepted) {
            stopForegroundNow()
        }
    }

    /** Конец подключения: таймеры снимаются, ответы фоновых потоков этого подключения больше не нужны. */
    private fun endRun() {
        runId++
        connectionId++
        main.removeCallbacks(checkTask)
        main.removeCallbacks(feedPollTask)
        feedWaiter.stop()
        pollMinutesLogged = null
        main.removeCallbacks(networkTimeout)
        main.removeCallbacks(reconnectTimeout)
        reconnectProbeTask?.let { main.removeCallbacks(it) }
        reconnectProbeTask = null
        awaitingInterface = null
        waitingNetwork = null
        connectFeed.clear()
        cancelConnectFeedTimeout()
        connectStep = null
        fullProbeBusy = false
        selectSpreadTask?.let { main.removeCallbacks(it) }
        selectSpreadTask = null
        running = null
        pendingApply = null
        lastCheckAt = null
        cancelWakeAlarm()
        wakeCheckPending = false
        wakeFeedPending = false
        releaseWakeIfDone()
    }

    /**
     * Протокол варианта [key] работает в сети под туннелем — для уровня 1 бюджета замеров (BudgetedProbe). Сеть не
     * известна — не запоминается (строка в журнале).
     */
    private fun rememberWorkingProfile(key: String) {
        val v = running?.variant(key) ?: return
        val n = networkId()
        if (n == null) {
            say("info", "working protocol is not remembered: the network under the tunnel is not known")
            return
        }
        networkProfiles.save(NetworkProfile(n, v.profile, System.currentTimeMillis()))
    }

    // ---------- Замеры и подбор ----------

    /** Замер одного варианта на потоке замеров; итог — на главном (другое подключение — отброшен). */
    private fun probeOne(r: Int, key: String, done: (Probe) -> Unit) {
        probeThreads.go {
            val p = measure(key)
            main.post {
                if (r != runId) {
                    say("info", "probe of a finished connection ignored")
                    return@post
                }
                probes[key] = p
                done(p)
                pushState()
            }
        }
    }

    /** Поток замеров: реальный HTTP-запрос через вход (Tunnel.probe). */
    private fun measure(key: String): Probe {
        val t = tunnel ?: return Probe(false, null, CoreCodes.TUNNEL_CLOSED, System.currentTimeMillis())
        return try {
            val r = JSONObject(t.probe(key, PROBE_URL, PROBE_TIMEOUT_MS))
            // Подготовка входа (первый запрос: подъём устройства AmneziaWG, соединение с нодой) в замер не входит — ядро
            // меряет второй запрос у каждого входа (core/tunnel Probe); долгая подготовка — в журнал.
            val warmup = r.optLong("warmup_millis", 0)
            if (warmup >= SLOW_STEP_MS) {
                say("info", "probe of $key: warm-up $warmup ms (first request: amneziawg device up, connection to the node), " +
                    "request ${r.getLong("millis")} ms")
            }
            Probe(true, r.getLong("millis"), null, System.currentTimeMillis())
        } catch (e: Throwable) {
            val code = coreErrorCode(e.message)
            say("info", "probe failed: endpoint=$key code=$code")
            Probe(false, null, code, System.currentTimeMillis())
        }
    }

    /**
     * Полный замер [run] в пределах бюджета (BudgetedProbe, PanelProbe): волнами, каждая — не больше
     * [AutoParams.probeParallel] замеров сразу; следующая волна — по итогам прошлой. [done] — сколько замерено и сколько
     * ответили. В журнал — сколько кандидатов и бюджет до замера, итог и уровни после (без адресов).
     */
    private fun fullProbe(r: Int, run: ProbeRun, done: (probed: Int, answered: Int) -> Unit) {
        fullProbeBusy = true
        say("info", "full probe: ${run.total} endpoint(s) of the choice, budget ${run.budget}")
        lateinit var wave: () -> Unit
        wave = {
            val w = run.next(probes)
            if (w == null) {
                fullProbeBusy = false
                val got = run.results(probes)
                val answered = got.count { it.value.ok }
                val keys = (run.probed + listOfNotNull(current)).distinct()
                say("info", "full probe done: $answered of ${run.probed.size} answered (budget ${run.budget}, " +
                    "${run.total} endpoint(s), skipped by budget: ${run.skipped()}); " +
                    probeSummary(running?.variants ?: emptyList(), probes, keys, current, params.probeSummaryTop))
                say("info", run.summary(probes))
                if (run.probed.isNotEmpty()) rememberFullProbe(keys)
                done(run.probed.size, answered)
            } else {
                w.note?.let { say("info", it) }
                var left = w.variants.size
                for (v in w.variants) {
                    probeOne(r, v.key) { _ -> if (--left == 0) wave() }
                }
            }
        }
        wave()
    }

    /**
     * Итог полного замера — для правила «самый быстрый» при следующем подключении ([startByFreshProbe]): сеть под
     * туннелем и отпечаток ленты туннеля; их нет — не сохраняется (строка в журнале).
     */
    private fun rememberFullProbe(keys: List<String>) {
        val v = running
        val n = networkId()
        if (v == null || n == null) {
            say("info", "full probe is not remembered: ${if (v == null) "no tunnel" else "the network under the tunnel is not known"}")
            return
        }
        fullProbes.save(FullProbeRecord.of(System.currentTimeMillis(), n, v.fingerprint, keys, probes))
    }

    /**
     * После полного замера в текущем подключении: есть ли заметно более быстрый вариант ([fasterAfterFullProbe]). Сейчас
     * служба на него не переходит — переход заметен (selector рвёт открытые соединения); он будет первым при следующем
     * подключении, пока замер свежий. Решение — строкой в журнале.
     */
    private fun judgeFaster(v: FeedView, seen: Map<String, Probe>) {
        val s = machine.state
        if (s !is VpnState.Connected && s !is VpnState.Checking) return
        val d = fasterAfterFullProbe(v.variants, seen, current, params, blockVerdicts.avoid(System.currentTimeMillis()))
        say("info", "auto after the full probe: ${d.why}")
    }

    /** Номер сети под туннелем (Network.getNetworkHandle): та же сеть — тот же номер, пока она не переподключалась. */
    private fun networkId(): String? = underlying?.networkHandle?.toString()

    /**
     * Открыта панель протоколов: замер протоколов места — по входу на протокол, у текущей ноды первым (PanelProbe),
     * если подключено и замер ещё не идёт (итоги — в MSG_STATE).
     */
    private fun probeAll() {
        val v = running
        val s = machine.state
        if (v == null || (s !is VpnState.Connected && s !is VpnState.Checking)) {
            say("info", "probe all requested while ${s.name()}: shown are the last results (probes need the tunnel)")
            pushState()
            return
        }
        if (fullProbeBusy) {
            say("info", "probe all requested while a full probe runs: its results come shortly")
            return
        }
        val run = PanelProbe(probeSet(v.variants), v.variant(current), params)
        fullProbe(runId, run) { _, _ ->
            judgeFaster(v, run.results(probes))
            pushState()
        }
    }

    /** Смена входа без закрытия TUN (поток core), затем [then] на главном; отказ ядра — отказ подключения. */
    private fun selectThen(r: Int, key: String, then: () -> Unit) {
        if (key == current) {
            then()
            return
        }
        core.go {
            try {
                tunnel?.select(key) ?: throw CoreFailure(CoreCodes.TUNNEL_CLOSED, "tunnel is not running")
                main.post { if (r == runId) then() else say("info", "endpoint switch of a stopped connection ignored") }
            } catch (e: Throwable) {
                val code = coreErrorCode(e.message)
                say("error", "endpoint switch failed: code=$code", e)
                main.post { if (r == runId) failConnect(SelectFailure(code, actionFor(code)), running?.variant(current)) }
            }
        }
    }

    private fun scheduleCheck(delay: Long) {
        main.removeCallbacks(checkTask)
        main.postDelayed(checkTask, delay)
    }

    /** Обычная следующая проверка: пауза — по состоянию экрана ([checkDelay]); и будильник сна, если он нужен. */
    private fun scheduleRegularCheck() {
        scheduleCheck(checkDelay(powerState, params, powerParams))
        scheduleWakeAlarm()
    }

    /**
     * Фоновая проверка: только текущий вариант (трафик замеров — VPN-system docs/19); заодно — пора ли вернуться.
     * Регулярная проверка (неудач подряд нет) не видна пользователю (VpnState.Checking.quiet, docs/07, «Фоновая проверка
     * не видна»): вместо двух строк перехода — одна строка «routine check passed», подряд идущие сворачиваются в ×N
     * (LogFold); неудача — строкой warn и видимым повтором.
     */
    private fun check() {
        val v = running ?: return
        val key = current ?: return
        if (machine.state !is VpnState.Connected) {
            scheduleRegularCheck()
            return
        }
        val r = runId
        lastCheckAt = SystemClock.elapsedRealtime()
        val quiet = guard.failsInRow == 0
        machine.handle(VpnEvent.CheckStarted(quiet))
        probeOne(r, key) { p ->
            if (wakeCheckPending) {
                wakeCheckPending = false
                releaseWakeIfDone()
            }
            if (machine.state !is VpnState.Checking) return@probeOne
            if (p.ok) {
                guard.passed()
                if (quiet) say("info", "routine check passed: $key ${p.millis} ms")
                machine.handle(VpnEvent.CheckPassed)
                scheduleRegularCheck()
                maybeReturn(r, v)
                return@probeOne
            }
            val from = v.variant(key)
            when (val d = afterFailedCheck(guard.failed(), params, v.choice, (pendingApply ?: feed)?.choice)) {
                is CheckDecision.Retry -> {
                    say("warn", "check failed ${d.failsInRow}/${params.failsBeforeSwitch} (${p.code}): checking again soon")
                    machine.handle(VpnEvent.CheckSoftFailed)
                    scheduleCheck(params.checkRetryMillis)
                }
                is CheckDecision.Fail -> {
                    say("warn", "the chosen protocol does not answer (${p.code}): no switching, the user chooses")
                    checkBlocked(listOf(key), "check")
                    machine.handle(VpnEvent.CheckFailed)
                    failConnect(d.failure, from, 1, 0, SwitchReason.CHECK_FAILED)
                }
                CheckDecision.Select -> {
                    checkBlocked(listOf(key), "check")
                    machine.handle(VpnEvent.CheckFailed)
                    select(r, v, from, SwitchReason.CHECK_FAILED)
                }
                CheckDecision.ApplyNewerFeed -> applyNewerFeed(r, from)
            }
        }
    }

    /**
     * Подбор после отказа [from] (состояние «подбор»): полный замер, лучший рядом с ним; нет — отказ по выбору (в другое
     * место — только при месте «Авто»: так работает [best] над разрешёнными вариантами ленты).
     */
    private fun select(r: Int, v: FeedView, from: Variant?, reason: SwitchReason) {
        // Разброс (selectSpreadMillis): подбор не по действию пользователя начинается со случайной задержки — клиенты
        // общего сбоя не меряют ноды разом. Туннель всё это время поднят: трафик мимо VPN не уходит.
        selectSpreadTask?.let { main.removeCallbacks(it) }
        selectSpreadTask = null
        val delay = selectSpreadMillis(reason, params, Random.Default)
        if (selectIsAutomatic(reason)) {
            say("info", "full probe after ${reason.code} starts in $delay ms (spread 0-${params.probeSpreadMaxMillis / 1000} s: " +
                "clients of a common failure do not probe at once)")
        }
        if (delay <= 0) {
            probeAndSelect(r, v, from, reason)
            return
        }
        lateinit var task: Runnable
        task = Runnable {
            if (selectSpreadTask !== task) return@Runnable
            selectSpreadTask = null
            if (r != runId || machine.state != VpnState.Selecting) {
                say("info", "spread wait ended in ${machine.state.name()}: the full probe after ${reason.code} is not needed")
                return@Runnable
            }
            probeAndSelect(r, v, from, reason)
        }
        selectSpreadTask = task
        main.postDelayed(task, delay)
    }

    private fun probeAndSelect(r: Int, v: FeedView, from: Variant?, reason: SwitchReason) {
        val exclude = setOfNotNull(from?.key)
        val run = BudgetedProbe(probeSet(v.variants).filter { it.key !in exclude }, params, near = from,
            lastProfile = networkProfiles.profileFor(networkId()), avoid = blockVerdicts.avoid(System.currentTimeMillis()))
        fullProbe(r, run) { probed, answered ->
            if (machine.state != VpnState.Selecting) return@fullProbe
            // Только замеры этого подбора и отказавший (прежние итоги не замеренных бюджетом входов не в счёт).
            val seen = run.results(probes) + listOfNotNull(from?.let { f -> probes[f.key]?.let { f.key to it } })
            checkBlocked(blockCheckCandidates(v.variants, seen, from?.key), "select")
            val b = best(v.variants, seen, near = from, exclude = exclude, avoid = blockVerdicts.avoid(System.currentTimeMillis()))
            if (b == null) {
                failConnect(noWorkingFailure(v.choice), from, probed, answered, reason)
                return@fullProbe
            }
            selectThen(r, b.key) {
                if (machine.state != VpnState.Selecting) return@selectThen
                val now = System.currentTimeMillis()
                machine.handle(VpnEvent.SelectionSucceeded(since))
                current = b.key
                if (reason == SwitchReason.CHECK_FAILED) {
                    guard.switchedAway(fromPrimary = from?.key == guard.primary, now = now)
                    previous = from?.key
                    notes.switched(from, b)
                } else {
                    // Смена выбора или ленты — действие пользователя или панели: новый вариант — основной, «Вернуть» нет.
                    guard.reset(b.key)
                    previous = null
                    notes.switched(null, b)
                }
                journal.add(SwitchRecord(now, from?.let { VariantRef.of(it) }, VariantRef.of(b), reason, probed, answered,
                    probes[b.key]?.millis, SwitchRecord.OK))
                saveWorking(b.key)
                scheduleRegularCheck()
                pushState()
            }
        }
    }

    /** Возврат на основной (Ф2-5): после паузы — замер основного; ответил — переход обратно. */
    private fun maybeReturn(r: Int, v: FeedView) {
        val primary = v.variant(guard.primary) ?: return
        val now = System.currentTimeMillis()
        if (!guard.away || primary.key == current || !primary.chosen || !guard.returnDue(now)) return
        probeOne(r, primary.key) { p ->
            val s = machine.state
            if (s !is VpnState.Connected) return@probeOne
            if (!p.ok) {
                guard.returnCheckFailed(System.currentTimeMillis())
                say("info", "primary endpoint still does not answer (${p.code}): next check in ${guard.returnPauseMillis / 1000} s")
                return@probeOne
            }
            val from = v.variant(current)
            machine.handle(VpnEvent.SelectionStarted)
            selectThen(r, primary.key) {
                if (machine.state != VpnState.Selecting) return@selectThen
                val at = System.currentTimeMillis()
                machine.handle(VpnEvent.SelectionSucceeded(since))
                current = primary.key
                previous = null
                guard.returned(at)
                journal.add(SwitchRecord(at, from?.let { VariantRef.of(it) }, VariantRef.of(primary), SwitchReason.PRIMARY_BACK,
                    1, 1, p.millis, SwitchRecord.OK))
                notes.returned(primary)
                saveWorking(primary.key)
                pushState()
            }
        }
    }

    /** «Вернуть» (уведомление или интерфейс): на вариант до перехода, если он отвечает; не отвечает — видно. */
    private fun revert(origin: String) {
        val v = running
        val target = v?.variant(previous)
        if (v == null || target == null || machine.state !is VpnState.Connected) {
            say("info", "revert from $origin ignored: no previous endpoint or not connected (${machine.state.name()})")
            pushState()
            return
        }
        val r = runId
        probeOne(r, target.key) { p ->
            if (machine.state !is VpnState.Connected) return@probeOne
            val cur = v.variant(current)
            if (!p.ok) {
                journal.add(SwitchRecord(System.currentTimeMillis(), cur?.let { VariantRef.of(it) }, VariantRef.of(target),
                    SwitchReason.USER_REVERT, 1, 0, null, p.code ?: "probe_failed"))
                if (cur != null) notes.revertFailed(target, cur)
                pushState()
                return@probeOne
            }
            machine.handle(VpnEvent.SelectionStarted)
            selectThen(r, target.key) {
                if (machine.state != VpnState.Selecting) return@selectThen
                val at = System.currentTimeMillis()
                machine.handle(VpnEvent.SelectionSucceeded(since))
                current = target.key
                previous = cur?.key
                guard.reset(target.key)
                // Уведомление о переходе больше не верно: VPN снова на прежнем варианте.
                notes.settle(NoticeEvent.REVERTED)
                journal.add(SwitchRecord(at, cur?.let { VariantRef.of(it) }, VariantRef.of(target), SwitchReason.USER_REVERT,
                    1, 1, p.millis, SwitchRecord.OK))
                saveWorking(target.key)
                pushState()
            }
        }
    }

    /**
     * Новая лента при поднятом туннеле. Тот же отпечаток подключений — туннель остаётся (смена только порядка — не
     * повод переподключаться, VPN-system docs/19); текущий вариант больше не под выбором — подбор под новый выбор.
     * Другой отпечаток — туннель заново на новой ленте с текущим вариантом, если он есть (TUN не закрывается до запуска
     * нового).
     */
    private fun applyFeedWhileConnected(v: FeedView) {
        val old = running ?: run {
            // Туннель ещё запускается на сохранённой ленте (панель не ответила вовремя, connectFeedTimedOut): новая
            // применяется, когда VPN подключится.
            if (machine.state == VpnState.Connecting) {
                say("info", "new feed while the tunnel starts on the saved one: applied once connected")
                pendingApply = v
            }
            return
        }
        if (machine.state !is VpnState.Connected) {
            // Идёт проверка или подбор: лента применится, когда снова «подключено» (onTransition).
            say("info", "new feed while ${machine.state.name()}: applied once connected")
            pendingApply = v
            if (v.settingsFingerprint != old.settingsFingerprint) recordApply("pending")
            return
        }
        val cur = v.variant(current)
        if (v.fingerprint == old.fingerprint && cur != null && cur.chosen) {
            running = v
            say("info", "new feed with the same connections: the connection stays")
            pushState()
            return
        }
        machine.handle(VpnEvent.SelectionStarted)
        applyFeedSelecting(v, cur)
    }

    /** Новая лента в состоянии «подбор»: те же подключения — подбор по новому выбору, другие — туннель заново на ней. */
    private fun applyFeedSelecting(v: FeedView, cur: Variant?) {
        val old = running ?: return
        val r = runId
        // Другие настройки устройства (маршрутизация, приложения): итог применения — интерфейсу и в журнал.
        val settingsChanged = v.settingsFingerprint != old.settingsFingerprint
        if (v.fingerprint == old.fingerprint) {
            running = v
            say("info", "device choice changed in the feed: choosing a variant of the new choice")
            select(r, v, cur, SwitchReason.CHOICE_CHANGED)
            return
        }
        val plan = connectPlan(v.variants, current)
        if (plan == null) {
            val f = noneAllowedFailure(v.variants, v.choice)
            failConnect(f, cur)
            if (settingsChanged) settingsFailed(f.code)
            return
        }
        val network = currentNetwork() ?: run {
            failConnect(SelectFailure(CoreCodes.NETWORK_UNAVAILABLE, Action.RETRY), cur)
            if (settingsChanged) settingsFailed(CoreCodes.NETWORK_UNAVAILABLE)
            return
        }
        say("info", "new feed with other connections: restarting the tunnel on it (new TUN first, then the old one closes)")
        val started = ticket()
        core.go {
            try {
                replaceTunnel(v, plan.start.key, network)
                main.post {
                    if (settingsChanged && replacementMustBeAdopted(replyFate(started, ticket()))) recordApply("applied")
                    if (adoptedElsewhere(started, v, plan.start.key, "new feed")) return@post
                    running = v
                    val from = old.variant(current)
                    current = plan.start.key
                    probes.clear()
                    probeOne(r, plan.start.key) { p ->
                        if (machine.state != VpnState.Selecting) return@probeOne
                        if (p.ok) {
                            machine.handle(VpnEvent.SelectionSucceeded(since))
                            guard.reset(plan.start.key)
                            previous = null
                            journal.add(SwitchRecord(System.currentTimeMillis(), from?.let { VariantRef.of(it) },
                                VariantRef.of(plan.start), SwitchReason.FEED_CHANGED, 1, 1, p.millis, SwitchRecord.OK))
                            saveWorking(plan.start.key)
                            scheduleRegularCheck()
                            pushState()
                        } else if (v.choice.protocolAuto) {
                            select(r, v, plan.start, SwitchReason.FEED_CHANGED)
                        } else {
                            failConnect(SelectFailure(AutoCodes.PROTOCOL_NOT_RESPONDING, Action.PICK_PROTOCOL), plan.start,
                                1, 0, SwitchReason.FEED_CHANGED)
                        }
                    }
                }
            } catch (e: Throwable) {
                val code = coreErrorCode(e.message)
                say("error", "tunnel restart on the new feed failed: code=$code", e)
                stopTunnel()
                main.post {
                    if (failureMustBeShown(replyFate(started, ticket()))) {
                        failConnect(SelectFailure(code, actionFor(code)), cur)
                        if (settingsChanged) settingsFailed(code)
                    }
                }
            }
        }
    }

    /** Итог применения настроек устройства ([settingsApply]): строка журнала и состояние интерфейсу. */
    private fun recordApply(result: String, code: String? = null) {
        val o = JSONObject().put("at", System.currentTimeMillis()).put("result", result)
        code?.let { o.put("code", it) }
        settingsApply = o
        when (result) {
            "applied" -> say("info", "device settings applied: the tunnel runs on the new feed (the vpn interface was not closed)")
            "pending" -> say("info", "device settings changed while ${machine.state.name()}: applied once connected")
            else -> say("warn", "device settings not applied: $result${code?.let { " code=$it" } ?: ""}")
        }
        pushState()
    }

    /** Настройки не применились, VPN остановлен: итог интерфейсу и уведомление с кнопкой «Подключить». */
    private fun settingsFailed(code: String) {
        recordApply("failed", code)
        notes.settingsFailed(code)
    }

    // ---------- Ключ WireGuard ----------

    /** MSG_WG_KEY: открытый ключ устройства (создаётся при необходимости) — ответом тому, кто спросил. */
    private fun wgKey(msg: Message) {
        val client = msg.replyTo ?: run {
            say("warn", "wireguard key request without replyTo ignored")
            return
        }
        val id = msg.arg1
        val rotate = msg.data.getBoolean(VpnIpc.KEY_ROTATE, false)
        keys.go {
            val reply = try {
                VpnIpc.wgKeyReply(id, wgKeys.publicKey(rotate), null)
            } catch (e: Throwable) {
                say("error", "wireguard key is not available: ${e.message}", e)
                VpnIpc.wgKeyReply(id, null, CoreCodes.WG_KEY_STORE_FAILED)
            }
            try {
                client.send(reply)
            } catch (e: RemoteException) {
                say("warn", "wireguard key reply not delivered (interface process died): $e")
            }
        }
    }

    /**
     * Поток core: приватный ключ для ядра. Хранилище отказало (Keystore, диск) — "" с записью в журнал: входы
     * WireGuard/AmneziaWG получат wg_private_key_missing, остальные подключаются (docs/07-configuration.md).
     */
    private fun wgPrivateKey(): String = try {
        wgKeys.privateKeyForCore()
    } catch (e: Throwable) {
        say("error", "wireguard key store failed; wireguard/amneziawg endpoints get wg_private_key_missing", e)
        ""
    }

    // ---------- TUN, сеть, ядро ----------

    /**
     * Поток core: туннель VPN остановлен. [next] — план блокировки (по умолчанию — текущий, если блокирующий VPN можно
     * поднять): блокирующий TUN поднимается до закрытия TUN туннеля, так приложения из плана мимо VPN не выходят ни на
     * миг (kill switch при отказе и «Отключить»). null — закрыть и блокирующий TUN (onRevoke, onDestroy).
     *
     * [hold] — держащий интерфейс при постоянной VPN (AlwaysOnHold.kt: пауза после «Отключить»), если блокирующего TUN
     * нет: он тоже поднимается до закрытия TUN туннеля, и интерфейс VPN не пропадает ни на миг (иначе Android показал бы
     * «Нет подключения к постоянной VPN»). null — держащий интерфейс закрывается (отказ, отзыв, отключение без паузы).
     */
    private fun stopTunnel(next: BlockPlan? = if (blockAllowed) blockPlanNow else null, hold: HoldPlan? = null) {
        val vpnTunUp = tun != null
        val fresh = when {
            next == null -> null
            // Прежний блокирующий TUN неактивен, если после него поднимался TUN туннеля, — нужен новый.
            vpnTunUp || blockTun == null || blockApplied != next -> establishBlock(next)
            else -> null
        }
        val blockKept = fresh != null || (next != null && !vpnTunUp && blockTun != null && blockApplied == next)
        // Держащий интерфейс того же вида уже поднят и после него TUN туннеля не поднимался — он остаётся (на паузу из
        // подключения: только причина другая); иначе — новый до закрытия TUN туннеля.
        val holdKept = hold != null && !blockKept && !vpnTunUp && holdTun != null && holdApplied?.mode == hold.mode
        val holdFresh = if (hold != null && !blockKept && !holdKept) establishHold(hold) else null
        tunnel?.let {
            try {
                it.close()
            } catch (e: Throwable) {
                say("warn", "tunnel close: ${e.message}")
            }
        }
        tunnel = null
        tun?.let {
            try {
                it.close()
            } catch (e: IOException) {
                say("warn", "tun close: $e")
            }
        }
        tun = null
        when {
            holdFresh != null -> {
                closeHoldTun("replaced")
                holdTun = holdFresh
                holdApplied = hold
                say("info", "vpn interface held without the tunnel (the tunnel stopped): ${hold!!.describe()}")
                main.post { onHold(hold) }
            }
            holdKept -> if (holdApplied != hold) {
                holdApplied = hold
                say("info", "vpn interface stays held (the same interface): ${hold!!.describe()}")
                main.post { onHold(hold) }
            }
            else -> {
                closeHold(if (hold == null) "not needed after the stop" else "app blocking holds the interface or the hold failed")
                // Держать не вышло (establishHold записал причину): паузы нет — Android покажет предупреждение.
                if (hold != null && !blockKept) main.post { holdFailed(hold) }
            }
        }
        when {
            fresh != null -> {
                closeBlockTun("replaced")
                blockTun = fresh.first
                blockApplied = next
                main.post { onBlock(fresh.second) }
            }
            next == null -> closeBlock("nothing to block")
            // Новый не поднялся (состояние с кодом уже у интерфейса), а прежний неактивен или не по плану — закрыть.
            vpnTunUp || blockApplied != next -> {
                closeBlockTun("not usable for the new plan")
                blockApplied = null
            }
        }
    }

    /** Поток core: блокировка по [plan] без туннеля VPN (ничего не делает, пока поднят TUN туннеля). */
    private fun applyBlock(plan: BlockPlan?, why: String) {
        if (tun != null) return
        if (plan == null) {
            closeBlock(why)
            return
        }
        if (blockTun != null && blockApplied == plan) return
        val fresh = establishBlock(plan) ?: return
        closeBlockTun("replaced")
        blockTun = fresh.first
        blockApplied = plan
        say("info", "app blocking is on ($why): ${plan.describe()}")
        main.post { onBlock(fresh.second) }
        // Интерфейс VPN теперь держит блокирующий TUN (он уже принял маршруты): держащий не нужен.
        closeHold("app blocking holds the vpn interface")
    }

    // ---------- Постоянная VPN: держащий интерфейс (AlwaysOnHold.kt; docs/07, «Постоянная VPN: пауза и предупреждение Android») ----------

    /** Постоянная VPN глазами Android сейчас; отказ системы — alwaysOn null (строка error — в [leakProtection]). */
    private fun alwaysOnNow(): AlwaysOnState =
        leakProtection()?.let { AlwaysOnState(it.getBoolean("always_on"), it.getBoolean("lockdown")) } ?: AlwaysOnState(null, false)

    /** Блокирующий VPN приложений сам держит интерфейс (план есть и его можно поднять). */
    private fun appBlockingHolds(): Boolean = blockAllowed && blockPlanNow != null

    /** Держащий интерфейс нужен или поднят: служба остаётся на переднем плане с его уведомлением. */
    private fun holdWanted(): Boolean = holdStatus != null || pausedBy != null

    /**
     * «Отключить» ([origin]): при постоянной VPN и включённой «Пауза вместо отключения» — план паузы для [stopTunnel];
     * иначе null и, если постоянная VPN включена, строка о том, что Android покажет предупреждение. Решение — в журнал.
     */
    private fun pauseOnDisconnect(origin: String): HoldPlan? {
        val a = alwaysOnNow()
        if (origin == SIGN_OUT) {
            // Выход из аккаунта или удаление устройства: подключаться больше не с чем — VPN выключается полностью, пауза
            // не держится (её «Подключить» не сработало бы). Постоянную VPN выключает пользователь в настройках Android.
            pausedBy = null
            alwaysOnGapLine(a, "signed out: no pause without an account")?.let { say("warn", it) }
            return null
        }
        val d = holdDecision(a, HoldReason.PAUSE, settings.alwaysOnPause, appBlockingHolds())
        if (a.alwaysOn != false) say("info", "disconnect by $origin under always-on vpn: ${d.why}")
        if (d.plan == null && !appBlockingHolds()) alwaysOnGapLine(a, "disconnected by $origin")?.let { say("warn", it) }
        pausedBy = if (d.plan != null) origin else null
        if (d.plan != null) say("info", "vpn paused by $origin: ${d.plan.describe()} (\"connect\" ends the pause)")
        return d.plan
    }

    /**
     * Подключение ([origin]) при постоянной VPN, пока TUN туннеля нет (лента, ожидание сети): держащий интерфейс сразу —
     * Android не показывает предупреждение на время подключения. Пауза кончается (тот же интерфейс, другая причина).
     */
    private fun holdWhileConnecting(origin: String) {
        pausedBy?.let { say("info", "pause by $it ends: connect requested by $origin") }
        pausedBy = null
        val a = alwaysOnNow()
        val d = holdDecision(a, HoldReason.CONNECTING, settings.alwaysOnPause, appBlockingHolds())
        if (a.alwaysOn == false) return
        say("info", "connect under always-on vpn: ${d.why}")
        val plan = d.plan ?: return
        core.go { applyHold(plan, "connect by $origin") }
    }

    /** Поток core: держащий интерфейс по [plan], пока TUN туннеля нет; тот же вид уже поднят — только новая причина. */
    private fun applyHold(plan: HoldPlan, why: String) {
        if (tun != null) {
            say("info", "vpn interface is not held ($why): the vpn tunnel is already up")
            return
        }
        if (holdTun != null && holdApplied?.mode == plan.mode) {
            if (holdApplied != plan) {
                holdApplied = plan
                say("info", "vpn interface stays held ($why, the same interface): ${plan.describe()}")
                main.post { onHold(plan) }
            }
            return
        }
        val fresh = establishHold(plan) ?: return
        closeHoldTun("replaced")
        holdTun = fresh
        holdApplied = plan
        say("info", "vpn interface held without the tunnel ($why): ${plan.describe()}")
        main.post { onHold(plan) }
    }

    /**
     * Поток core: держащий TUN по [plan] (holdTunSpec). Отказ Android — null и строка error: интерфейса нет, Android
     * покажет своё предупреждение.
     */
    private fun establishHold(plan: HoldPlan): ParcelFileDescriptor? {
        val spec = holdTunSpec(plan.mode, packageName)
        val session = getString(if (plan.reason == HoldReason.PAUSE) R.string.hold_session_pause else R.string.app_name)
        return try {
            val b = Builder().setSession(session).setMtu(BLOCK_MTU)
            for ((a, l) in spec.addresses) b.addAddress(a, l)
            for ((a, l) in spec.routes) b.addRoute(a, l)
            spec.dns?.let { b.addDnsServer(it) }
            for (pkg in spec.disallowed) b.addDisallowedApplication(pkg)
            b.establish() ?: throw IllegalStateException("VpnService.Builder.establish returned null")
        } catch (e: Exception) {
            say("error", "vpn interface is not held (${plan.describe()}): android shows its always-on vpn warning", e)
            null
        }
    }

    /** Поток core: закрыть держащий TUN и сообщить интерфейсу. */
    private fun closeHold(why: String) {
        if (holdTun == null && holdApplied == null) return
        closeHoldTun(why)
        holdApplied = null
        main.post { onHold(null) }
    }

    private fun closeHoldTun(why: String) {
        val t = holdTun ?: return
        holdTun = null
        try {
            t.close()
            say("info", "held vpn interface closed: $why")
        } catch (e: IOException) {
            say("warn", "held vpn interface close: $e")
        }
    }

    /** Главный поток: держащий интерфейс [plan] не поднялся — пауза не состоялась (видно: «Не подключено» и журнал). */
    private fun holdFailed(plan: HoldPlan) {
        if (plan.reason != HoldReason.PAUSE || pausedBy == null) return
        say("warn", "pause by $pausedBy did not hold the vpn interface: the vpn is off, android shows its always-on warning")
        pausedBy = null
        val st = machine.state
        if ((st == VpnState.Disconnected || st is VpnState.Failed) && holdStatus == null) stopForegroundNow()
        pushState()
    }

    /**
     * Пауза ещё нужна? Постоянную VPN выключили в настройках Android ([why]: интерфейс открыт или спросил о ней) — пауза
     * кончается, держащий интерфейс закрывается; включили или выключили «Блокировать соединения без VPN» — интерфейс
     * нового вида. Android об этом службе не сообщает, поэтому проверка — когда открывают приложение.
     */
    private fun recheckPause(why: String) {
        val by = pausedBy ?: return
        val d = holdDecision(alwaysOnNow(), HoldReason.PAUSE, settings.alwaysOnPause, appBlockingHolds())
        val plan = d.plan
        if (plan == null) {
            if (appBlockingHolds()) return
            say("info", "pause by $by ends ($why): ${d.why}; the held interface closes")
            pausedBy = null
            core.go { closeHold("the pause is not needed: ${d.why}") }
            return
        }
        if (plan != holdStatus) core.go { applyHold(plan, why) }
    }

    /** Главный поток: держащий интерфейс поднят ([plan]) или закрыт (null) — экрану и в уведомление. */
    private fun onHold(plan: HoldPlan?) {
        if (plan == holdStatus) return
        holdStatus = plan
        if (plan == null && pausedBy != null) {
            // Интерфейс держит блокирующий VPN приложений — пауза остаётся (вернётся, если блокировка уйдёт); иначе — кончилась.
            if (appBlockingHolds()) {
                say("info", "pause by $pausedBy: app blocking holds the vpn interface now")
            } else {
                say("info", "pause by $pausedBy ends: the held interface is closed")
                pausedBy = null
            }
        }
        val st = machine.state
        val idle = st == VpnState.Disconnected || st is VpnState.Failed
        if (idle && plan == null && foreground && !blockKeepsForeground() && pausedBy == null) stopForegroundNow()
        pushState()
    }

    /**
     * Поток core: блокирующий TUN (AppBlock.kt) — адреса TUN, весь интернет и DNS внутрь, приложения плана; выхода нет:
     * пакеты никто не читает. Отказ Android — null, состояние с кодом [BlockProblems.ESTABLISH] интерфейсу.
     */
    private fun establishBlock(p: BlockPlan): Pair<ParcelFileDescriptor, BlockStatus>? {
        val b = Builder().setSession(getString(R.string.block_session)).setMtu(BLOCK_MTU)
        try {
            b.addAddress("172.19.0.1", 30).addAddress("fdfe:dcba:9876::1", 126)
            b.addRoute("0.0.0.0", 0).addRoute("::", 0).addDnsServer("172.19.0.2")
            var added = 0
            var missing = 0
            for (pkg in p.packages) {
                try {
                    if (p.allowed) b.addAllowedApplication(pkg) else b.addDisallowedApplication(pkg)
                    if (pkg != packageName) added++
                } catch (e: PackageManager.NameNotFoundException) {
                    missing++
                }
            }
            // Имена пакетов в журнал не пишутся — только счёт.
            if (missing > 0) say("warn", "app blocking: $missing package(s) are not installed and were skipped")
            if (p.allowed && added == 0) {
                say("info", "app blocking: none of the blocked apps is installed, nothing to block")
                main.post { onBlock(blockStatusOf(p, active = false, apps = 0, problem = null)) }
                return null
            }
            val pfd = b.establish() ?: throw IllegalStateException("VpnService.Builder.establish returned null")
            say("info", "blocking vpn established: ${p.describe()} installed=$added")
            return pfd to blockStatusOf(p, active = true, apps = added, problem = null)
        } catch (e: Exception) {
            say("error", "blocking vpn is not established: the apps of the plan are not blocked", e)
            main.post { onBlock(blockStatusOf(p, active = false, apps = 0, problem = BlockProblems.ESTABLISH)) }
            return null
        }
    }

    /** Поток core: закрыть блокирующий TUN и сообщить интерфейсу. */
    private fun closeBlock(why: String) {
        if (blockTun == null && blockApplied == null) return
        closeBlockTun(why)
        blockApplied = null
        main.post { onBlock(null) }
    }

    private fun closeBlockTun(why: String) {
        val t = blockTun ?: return
        blockTun = null
        try {
            t.close()
            say("info", "blocking vpn closed: $why")
        } catch (e: IOException) {
            say("warn", "blocking vpn close: $e")
        }
    }

    private fun blockStatusOf(p: BlockPlan, active: Boolean, apps: Int, problem: String?) =
        BlockStatus(active = active, allExcept = !p.allowed, apps = apps, killSwitch = p.killSwitch, problem = problem)

    /**
     * Главный поток: план блокировки по последней ленте и, если VPN не подключён, — блокирующий VPN по нему. Отметка для
     * перезагрузки ([BlockMarker]) — тут же. Нет разрешения VPN (другой VPN выбран, разрешение отозвано) — блокировки
     * нет: состояние с кодом, уведомление, строка в журнале.
     */
    private fun settleBlocking(why: String) {
        val v = feed
        val plan = if (v == null) null else try {
            BlockPlan.of(JSONObject(Mobile.tunPlan(v.body)), packageName)
        } catch (e: Throwable) {
            say("error", "app blocking plan is not available ($why): code=${coreErrorCode(e.message)}", e)
            null
        }
        val changed = plan != blockPlanNow
        blockPlanNow = plan
        blockMarker.set(plan != null)
        if (changed) say("info", "app blocking plan ($why): ${plan?.describe() ?: "nothing to block"}")
        val st = machine.state
        if (st != VpnState.Disconnected && st !is VpnState.Failed) return
        if (plan == null) {
            // На паузе при постоянной VPN блокирующий TUN уходит, а интерфейс VPN должен остаться: держащий — до его
            // закрытия.
            val hold = pausedBy?.let { holdDecision(alwaysOnNow(), HoldReason.PAUSE, settings.alwaysOnPause, false).plan }
            core.go {
                hold?.let { applyHold(it, why) }
                applyBlock(null, why)
            }
            if (blockStatus != null) onBlock(null)
            return
        }
        // VPN у другого приложения: `prepare` забрал бы его (AutoStart.kt) — блокировки нет, пока пользователь не подключит Tayra.
        if (handedOver) {
            blockAllowed = false
            say("warn", "app blocking is needed ($why), but ${backgroundClaim(handedOver = true, otherVpn = null).why}: not blocked")
            // Об этом уже говорят уведомление «VPN передан другому приложению» и экран: второго уведомления не нужно.
            blockProblemShown = BlockProblems.REVOKED
            onBlock(blockStatusOf(plan, active = false, apps = 0, problem = BlockProblems.REVOKED))
            return
        }
        if (prepare(this) != null) {
            blockAllowed = false
            say("warn", "app blocking is needed but the vpn permission is not given (or another vpn is chosen): not blocked")
            onBlock(blockStatusOf(plan, active = false, apps = 0, problem = BlockProblems.PERMISSION))
            return
        }
        blockAllowed = true
        if (!foreground) startSelfForeground()
        core.go { applyBlock(plan, why) }
    }

    /** Главный поток: новое состояние блокировки — интерфейсу, в уведомление; отказ — отдельным уведомлением. */
    private fun onBlock(s: BlockStatus?) {
        if (s == blockStatus) return
        blockStatus = s
        val problem = s?.problem
        if (problem != null && problem != blockProblemShown) notes.blockProblem(problem)
        if (problem == null && blockProblemShown != null) notes.settle(NoticeEvent.BLOCK_PROBLEM_GONE)
        blockProblemShown = problem
        val st = machine.state
        val idle = st == VpnState.Disconnected || st is VpnState.Failed
        if (idle && s?.active != true && foreground && !blockKeepsForeground()) stopForegroundNow()
        if (foreground) notes.updateStatus(st, running?.variant(current), blockStatus)
        pushState()
    }

    /**
     * Блокирующий VPN держит службу на переднем плане: он нужен, его можно поднять, и он поднят или ещё поднимается
     * (состояния нет). Не поднялся (отказ, ни одно приложение не установлено) — передний план не нужен.
     */
    private fun blockKeepsForeground(): Boolean {
        val b = blockStatus
        return blockAllowed && blockPlanNow != null && (b == null || b.active)
    }

    /**
     * TUN по плану ядра (core/tunnel/plan.go): адреса, DNS, маршруты по версии Android, приложения. [lanBypass] —
     * `settings.lan_bypass` ленты (null — поля нет): только для строки журнала о локальной сети ([lanLine]); сам доступ
     * задают план (`tun_exclude`) и ядро (reject частных сетей, в том числе для «напрямую через Tayra»).
     */
    private fun buildTun(plan: JSONObject, lanBypass: Boolean?): ParcelFileDescriptor? {
        val b = Builder().setSession(getString(R.string.app_name)).setMtu(plan.getInt("mtu"))
        splitPrefix(plan.getString("address4")).let { (a, l) -> b.addAddress(a, l) }
        splitPrefix(plan.getString("address6")).let { (a, l) -> b.addAddress(a, l) }
        b.addDnsServer(plan.getString("dns"))
        val r = routesFor(Build.VERSION.SDK_INT, plan.strings("routes"), plan.strings("exclude"), plan.strings("legacy_routes"))
        for (p in r.routes) splitPrefix(p).let { (a, l) -> b.addRoute(a, l) }
        if (Build.VERSION.SDK_INT >= 33) {
            for (p in r.exclude) splitPrefix(p).let { (a, l) -> b.excludeRoute(IpPrefix(InetAddress.getByName(a), l)) }
        }
        val blocked = plan.strings("blocked")
        val mode = plan.getString("apps_mode")
        val system = plan.getString("apps_system")
        val applied = applyApps(b, mode, system, plan.strings("apps"), blocked, plan.strings("vpn_apps"))
        val apps = appsSummary(system, plan.strings("through_tayra"), plan.getBoolean("through_tayra_others"), packageName, applied.hidden)
        // Числа без имён пакетов: «напрямую через Tayra» (в TUN, ядро ведёт их direct) и «скрыто системой» (вне TUN).
        say("info", "tun plan applied: sdk=${Build.VERSION.SDK_INT} routes=${r.routes.size} exclude=${r.exclude.size} " +
            "apps_mode=$mode apps_system=$system through_tayra=${apps.throughTayra} hidden_by_system=${apps.hiddenBySystem} " +
            "blocked_apps=${blocked.size} kill_switch=${plan.getBoolean("kill_switch")}")
        // Локальная сеть закрыта для всех приложений в TUN (и «напрямую через Tayra»: их частные сети отклоняет ядро);
        // видят её только приложения, которые исключила система. При allowed (панель без routing.apps.hidden) — это все
        // приложения не из TUN: их число — по списку установленных. При all — только если система исключила скрытых.
        val reach = if ((mode != "all" || system == "disallowed") && lanBypass == false) {
            lanReachApps(system, applied.hidden, if (system == "allowed") installedPackages() else null, applied.inTun)
        } else {
            null
        }
        lanLine(lanBypass, mode, reach)?.let { say(it.level, it.text) }
        return b.establish()
    }

    /**
     * Приложения по плану ядра: [system] disallowed — эти мимо VPN, их скрывает система («скрыть VPN»; у панели без
     * routing.apps.hidden — все мимо VPN), allowed — в TUN только эти (панель без hidden при only), none — никого.
     * Приложения мимо VPN «напрямую через Tayra» остаются в TUN — их ведёт ядро. Неустановленные пакеты пропускаются со
     * строкой. Пакет самого приложения всегда в VPN ([appsFor]): запросы к API идут через туннель, и блокировка адресов
     * панели снаружи не мешает обновить конфигурацию (docs/07, «Резервные адреса»). Сокеты движков — protect(), мимо TUN.
     * При only хоть одно приложение из [vpnApps] должно быть установлено (иначе через VPN не шло бы ничего). Результат —
     * сколько приложений система исключила (disallowed, без своего пакета) и пакеты TUN при allowed ([AppsApplied]).
     */
    private fun applyApps(b: Builder, mode: String, system: String, apps: List<String>, blocked: List<String>, vpnApps: List<String>): AppsApplied {
        if (mode != "all" && mode != "bypass" && mode != "only") {
            throw CoreFailure("tunnel_options_invalid", "routing.apps.mode $mode")
        }
        if (system != "none" && system != "allowed" && system != "disallowed") {
            throw CoreFailure("tunnel_options_invalid", "tun plan apps_system $system")
        }
        val plan = appsFor(system, apps, packageName)
        if (plan.ownAdjusted) {
            say("info", "routing apps ($mode): this app stays in the VPN so that its API requests go through the tunnel")
        }
        var hidden = 0
        var missing = 0
        for (pkg in plan.packages) {
            try {
                if (system == "disallowed") b.addDisallowedApplication(pkg) else b.addAllowedApplication(pkg)
                if (system == "disallowed") hidden++
            } catch (e: PackageManager.NameNotFoundException) {
                missing++
            }
        }
        // Имена пакетов в журнал не пишутся (это данные пользователя): только счёт.
        if (missing > 0) say("warn", "routing apps ($mode): $missing package(s) are not installed and were skipped")
        if (mode == "only" && vpnApps.none { it != packageName && it !in blocked && installed(it) }) {
            throw CoreFailure(CoreCodes.APPS_NONE_INSTALLED, "none of the only-through-VPN apps is installed")
        }
        return AppsApplied(hidden = hidden, inTun = if (system == "allowed") plan.packages.toSet() else emptySet())
    }

    /** Пакет установлен (PackageManager его знает). */
    private fun installed(pkg: String): Boolean = try {
        if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(pkg, 0)
        }
        true
    } catch (e: PackageManager.NameNotFoundException) {
        false
    }

    /**
     * Пакеты, видимые приложению (`<queries>` MAIN/LAUNCHER манифеста, как у списка приложений в настройках), — для
     * счёта приложений вне TUN при `apps_system` allowed (панель без routing.apps.hidden, «Только выбранные приложения
     * через VPN»). PackageManager отказал — null и строка в журнале: строка о локальной сети выходит без числа.
     */
    private fun installedPackages(): List<String>? = try {
        val list = if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            packageManager.getInstalledApplications(0)
        }
        list.map { it.packageName }
    } catch (e: Exception) {
        say("warn", "installed apps are not readable: the number of apps outside the vpn is unknown " +
            "(${e.javaClass.simpleName})")
        null
    }

    private data class Underlying(val name: String, val index: Int, val type: String)

    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    /**
     * Сеть под туннелем — **лучшая** сеть телефона без VPN (NOT_VPN + INTERNET), та, что система сама выбрала бы для
     * такого запроса: Android 12+ — registerBestMatchingNetworkCallback, Android 10–11 — requestNetwork (запрос
     * удовлетворяет та же лучшая сеть; новую сеть он не поднимает, пока есть подходящая).
     *
     * Раньше было registerNetworkCallback: он сообщает **все** подходящие сети, и под туннелем оказывалась последняя
     * появившаяся — на телефонах с «Мобильными данными всегда включёнными» (Samsung) это фоновая мобильная сеть рядом с
     * Wi-Fi. Сокеты приложения к фоновой сети не привязываются (EPERM), а уходящая сеть отвечает ENONET: лента службы
     * падала за миллисекунды (SocketException), пока сеть не терялась (полевой журнал 26.10.2026, docs/07).
     *
     * NET_CAPABILITY_VALIDATED не требуется: в сетях, где проверка связи Android заблокирована (фильтрация), такая сеть
     * никогда не стала бы «проверенной», и VPN ждал бы сеть бесконечно; проверенную сеть система и так предпочитает.
     *
     * Сменилась при поднятом туннеле (Wi-Fi ↔ мобильная) — ядру новая сеть (Tunnel.setNetwork) и сразу проверка
     * текущего варианта. Потеряна — [underlying] сбрасывается (строка в журнале), до следующей лента идёт через сеть
     * процесса по умолчанию ([FeedRoutes]), а подключение ждёт сеть ([withNetwork]).
     */
    private fun trackNetworks() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: run {
            say("error", "connectivity manager is not available: the network under the tunnel is not tracked")
            return
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                main.post { onNetwork(network) }
            }

            override fun onLost(network: Network) {
                main.post {
                    if (underlying == network) {
                        underlying = null
                        say("info", "network under the tunnel lost: waiting for another")
                        networkLostUnderTunnel()
                    }
                }
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: android.net.LinkProperties) {
                main.post { onNetworkInterface(network) }
            }
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                cm.registerBestMatchingNetworkCallback(req, cb, main)
                say("info", "network under the tunnel: tracking the best non-vpn network (best matching callback)")
            } else {
                cm.requestNetwork(req, cb, main)
                say("info", "network under the tunnel: tracking the best non-vpn network (network request, android < 12)")
            }
        } catch (e: RuntimeException) {
            // SecurityException (нет разрешения) или TooManyRequestsException — без отслеживания: сеть берётся из
            // активной ([currentNetwork]), лента — через сеть процесса по умолчанию; видно в журнале.
            say("error", "the network under the tunnel is not tracked: ${Redact.exception(e)}")
            return
        }
        networkCallback = cb
    }

    private fun untrackNetworks() {
        val cb = networkCallback ?: return
        try {
            getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        } catch (e: IllegalArgumentException) {
            say("warn", "network callback was not registered: $e")
        }
        networkCallback = null
    }

    private fun onNetwork(network: Network) {
        if (underlying == network) return
        val was = underlying
        underlying = network
        if (was != null) {
            // Блокировка — свойство сети: выводы прежней сети «Авто» больше не применяет, проверять можно снова.
            blockVerdicts.networkChanged()
            blockLimiter.networkChanged()
        }
        val u = describe(network)
        say("info", "network under the tunnel ${if (was == null) "is" else "changed to"} ${u?.type ?: "unknown"} " +
            "(${if (u == null) "no interface yet" else "interface index ${u.index}"})")
        waitingNetwork?.let {
            waitingNetwork = null
            main.removeCallbacks(networkTimeout)
            it()
            return
        }
        if (!tunnelWorking()) return
        if (machine.state != VpnState.Reconnecting) {
            machine.handle(VpnEvent.NetworkChanged)
            beginReconnect()
        }
        main.removeCallbacks(reconnectTimeout)
        machine.handle(VpnEvent.NetworkAvailable)
        if (u == null) {
            // Интерфейс сети ещё не известен (LinkProperties придут следом): перенос — в onLinkPropertiesChanged.
            say("info", "new network under the tunnel has no interface yet: moving the tunnel when it is known")
            awaitingInterface = network
            return
        }
        moveTunnel(u, if (was == null) "after a loss" else "another network")
    }

    // ---------- Смена и потеря сети под туннелем (docs/07-configuration.md, «Смена сети») ----------

    private val reconnectParams = ReconnectParams.DEFAULT
    private val reconnectTimeout = Runnable { reconnectTimedOut() }
    private var reconnectProbeTask: Runnable? = null

    /** Новая сеть без интерфейса в onAvailable: перенос туннеля ждёт её LinkProperties. */
    private var awaitingInterface: Network? = null

    /** Туннель запущен и уже работал (подключено, проверка, подбор, переподключение): смена сети — не отказ. */
    private fun tunnelWorking(): Boolean {
        if (tunnel == null || running == null) return false
        val s = machine.state
        return s is VpnState.Connected || s is VpnState.Checking || s == VpnState.Selecting || s == VpnState.Reconnecting
    }

    /**
     * Начало переподключения: ответы проверок и подбора старой сети отбрасываются (новый [runId]), фоновая проверка
     * снята. Туннель и TUN остаются: трафик идёт в TUN и мимо VPN не уходит, пока сети нет.
     */
    private fun beginReconnect() {
        runId++
        main.removeCallbacks(checkTask)
        reconnectProbeTask?.let { main.removeCallbacks(it) }
        reconnectProbeTask = null
        awaitingInterface = null
        fullProbeBusy = false
    }

    /** Сеть под туннелем потеряна при работающем туннеле: ждём другую до [ReconnectParams.networkWaitMillis]. */
    private fun networkLostUnderTunnel() {
        if (!tunnelWorking()) return
        if (machine.state != VpnState.Reconnecting) {
            if (!machine.handle(VpnEvent.NetworkLost).accepted) return
            beginReconnect()
        }
        say("info", "no network under the tunnel: the tun stays up (no traffic leaves the vpn), waiting up to " +
            "${reconnectParams.networkWaitMillis / 1000} s for another")
        main.removeCallbacks(reconnectTimeout)
        main.postDelayed(reconnectTimeout, reconnectParams.networkWaitMillis)
    }

    private fun reconnectTimedOut() {
        if (machine.state != VpnState.Reconnecting || underlying != null) return
        say("warn", "no network under the tunnel for ${reconnectParams.networkWaitMillis / 1000} s: the vpn stops")
        failConnect(SelectFailure(CoreCodes.NETWORK_UNAVAILABLE, Action.RETRY), running?.variant(current), 0, 0,
            SwitchReason.NETWORK_CHANGED)
    }

    /** У новой сети появился интерфейс (onLinkPropertiesChanged): перенос туннеля, если он его ждал. */
    private fun onNetworkInterface(network: Network) {
        // Подключение ждёт сеть, и у неё появился интерфейс — продолжить (withNetwork).
        if (underlying == network) {
            waitingNetwork?.let {
                waitingNetwork = null
                main.removeCallbacks(networkTimeout)
                it()
                return
            }
        }
        if (awaitingInterface != network || underlying != network || machine.state != VpnState.Reconnecting) return
        val u = describe(network) ?: return
        awaitingInterface = null
        moveTunnel(u, "interface known")
    }

    /**
     * Ядро — на новую сеть (Tunnel.setNetwork); не вышло — запасной путь: ядро заново на новой сети (replaceTunnel,
     * новый TUN поднимается раньше, чем закрывается прежний). Затем — проверки текущего варианта ([reconnectProbe]).
     */
    private fun moveTunnel(u: Underlying, why: String) {
        if (tunnel == null) return
        val view = running ?: return
        val key = current ?: return
        val r = runId
        val started = ticket()
        say("info", "tunnel moves to the new network ($why): type=${u.type}; checking the current endpoint again")
        core.go {
            // Туннель — тот, что работает сейчас: его могла заменить новая лента, пока задача ждала очереди. Его уже нет
            // (замена не удалась и всё закрыла) — заново его здесь не поднимаем: отказ виден (RunGuard.kt).
            val now = tunnel
            if (now == null) {
                say("warn", "tunnel is gone before moving it to the new network: the connection fails")
                main.post {
                    if (failureMustBeShown(replyFate(started, ticket()))) {
                        failConnect(SelectFailure(CoreCodes.TUNNEL_CLOSED, Action.RETRY), view.variant(key))
                    }
                }
                return@go
            }
            try {
                now.setNetwork(u.name, u.index, u.type)
            } catch (e: Throwable) {
                say("warn", "tunnel network change failed (code=${coreErrorCode(e.message)}): restarting the core on the new network")
                try {
                    replaceTunnel(view, key, u)
                } catch (e2: Throwable) {
                    val code = coreErrorCode(e2.message)
                    say("error", "tunnel restart on the new network failed: code=$code", e2)
                    stopTunnel()
                    main.post {
                        if (failureMustBeShown(replyFate(started, ticket()))) failConnect(SelectFailure(code, actionFor(code)), view.variant(key))
                    }
                    return@go
                }
            }
            main.post { if (r == runId) reconnectProbe(r, 1) }
        }
    }

    /** Проверка текущего варианта на новой сети; решение — [afterReconnectProbe] (в счёт отказов проверок не идёт). */
    private fun reconnectProbe(r: Int, attempt: Int) {
        val v = running ?: return
        val key = current ?: return
        probeOne(r, key) { p ->
            if (machine.state != VpnState.Reconnecting) return@probeOne
            val cur = v.variant(key)
            val latest = (pendingApply ?: feed)?.choice
            when (val d = afterReconnectProbe(attempt, p.ok, reconnectParams, v.choice, latest)) {
                ReconnectDecision.Restored -> {
                    guard.passed()
                    machine.handle(VpnEvent.ReconnectSucceeded(since))
                    say("info", "the current endpoint answers on the new network (check $attempt): connected again")
                    // Протокол работает и в новой сети — уровень 1 бюджета замеров начнёт с него.
                    rememberWorkingProfile(key)
                    cur?.let {
                        journal.add(SwitchRecord(System.currentTimeMillis(), VariantRef.of(it), VariantRef.of(it),
                            SwitchReason.NETWORK_CHANGED, attempt, 1, p.millis, SwitchRecord.OK))
                    }
                    scheduleRegularCheck()
                    pushState()
                }
                is ReconnectDecision.ProbeAgain -> {
                    say("info", "the current endpoint does not answer on the new network yet (check $attempt/" +
                        "${reconnectParams.probeAttempts}, ${p.code}): again in ${d.delayMillis / 1000} s")
                    val task = Runnable { if (r == runId && machine.state == VpnState.Reconnecting) reconnectProbe(r, d.attempt) }
                    reconnectProbeTask = task
                    main.postDelayed(task, d.delayMillis)
                }
                ReconnectDecision.Select -> {
                    say("warn", "the current endpoint does not answer on the new network after $attempt check(s): choosing another")
                    machine.handle(VpnEvent.CheckFailed)
                    select(r, v, cur, SwitchReason.CHECK_FAILED)
                }
                ReconnectDecision.ApplyNewerFeed -> applyNewerFeed(r, cur)
                is ReconnectDecision.Fail -> {
                    say("warn", "the chosen protocol does not answer on the new network after $attempt check(s): no switching, the user chooses")
                    failConnect(d.failure, cur, attempt, 0, SwitchReason.NETWORK_CHANGED)
                }
            }
        }
    }

    /**
     * Протокол ленты туннеля закреплён и не отвечает, а у службы уже есть новая лента с протоколом «Авто» (настройку
     * сменили, пока шла проверка или переподключение, — лента ждала «подключено» в [pendingApply]): отказ
     * protocol_not_responding по старой ленте был бы ошибкой. Подбор — по новой ленте, строка в журнале.
     */
    private fun applyNewerFeed(r: Int, cur: Variant?) {
        val latest = pendingApply ?: feed ?: return
        pendingApply = null
        say("warn", "the protocol of the running feed is pinned, but the newest feed has protocol auto: choosing on the newest feed")
        machine.handle(VpnEvent.CheckFailed)
        if (r == runId) applyFeedSelecting(latest, cur)
    }

    /**
     * Сеть телефона под туннелем: отслеживаемая NetworkCallback, а до её первого ответа — активная, если это не сам
     * VPN. Нет ни той, ни другой — null (подключение ждёт сеть, [withNetwork]).
     */
    private fun currentNetwork(): Underlying? {
        underlying?.let { n -> describe(n)?.let { return it } }
        val cm = getSystemService(ConnectivityManager::class.java) ?: return null
        val n = cm.activeNetwork ?: return null
        if (cm.getNetworkCapabilities(n)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) return null
        return describe(n)?.also {
            underlying = n
            say("info", "network under the tunnel is not reported yet: using the active non-vpn network (${it.type})")
        }
    }

    private fun describe(n: Network): Underlying? {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return null
        val caps = cm.getNetworkCapabilities(n)
        val name = cm.getLinkProperties(n)?.interfaceName ?: return null
        val index = NetworkInterface.getByName(name)?.index ?: return null
        val type = when {
            caps == null -> "other"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> "other"
        }
        return Underlying(name, index, type)
    }

    /** Ядро зовёт это со своих потоков. */
    private val platform = object : Platform {
        override fun protect(fd: Int): Boolean = this@TayraVpnService.protect(fd)

        override fun resolve(host: String): String {
            val n = underlying ?: throw IllegalStateException("no underlying network to resolve the node address")
            return n.getAllByName(host).mapNotNull { it.hostAddress }.joinToString(",")
        }

        /**
         * Владелец соединения из TUN — для «Без интернета» (ядро зовёт только при непустом списке): uid по
         * ConnectivityManager.getConnectionOwnerUid (Android 10+, только активной VPN-службе), пакеты этого uid через
         * запятую. Не нашёлся — исключение: ядро пишет это в журнал (счёт, без адресов) и соединение идёт по остальным
         * правилам.
         */
        override fun connectionOwner(ipProtocol: Int, sourceAddress: String, sourcePort: Int, destinationAddress: String, destinationPort: Int): String {
            val cm = getSystemService(ConnectivityManager::class.java) ?: throw IllegalStateException("no connectivity service")
            val uid = cm.getConnectionOwnerUid(
                ipProtocol,
                InetSocketAddress(InetAddress.getByName(sourceAddress), sourcePort),
                InetSocketAddress(InetAddress.getByName(destinationAddress), destinationPort),
            )
            if (uid == android.os.Process.INVALID_UID) throw IllegalStateException("connection owner uid is unknown")
            return packageManager.getPackagesForUid(uid)?.joinToString(",")
                ?: throw IllegalStateException("uid $uid has no packages")
        }

        override fun log(level: String, message: String) {
            when (level) {
                "error" -> Log.e(CORE_TAG, message)
                "warn" -> Log.w(CORE_TAG, message)
                "info" -> Log.i(CORE_TAG, message)
                else -> Log.d(CORE_TAG, message)
            }
            // Строки ядра — без адресов и ключей (redact в Go); debug в файл не идёт (уровень движков — warn).
            if (level != "debug") serviceLog.write(level, CORE_TAG, message)
        }
    }

    // ---------- Сон телефона: экран, Doze, будильник (PowerPolicy.kt; docs/07, «Doze и батарея») ----------

    /** Состояние телефона по PowerManager; его нет — «экран включён» (обычные паузы проверок) со строкой `error`. */
    private fun currentPower(): PowerState {
        val pm = getSystemService(PowerManager::class.java) ?: run {
            say("error", "power manager is not available: the service treats the phone as awake (regular check pauses)")
            return PowerState.AWAKE
        }
        return powerStateOf(pm.isInteractive, pm.isDeviceIdleMode)
    }

    /**
     * Экран и Doze — приёмником в процессе службы (системные события доходят до незаэкспортированного приёмника).
     * Не зарегистрировался — состояние остаётся тем, что было при запуске (строка `error`).
     */
    private fun trackPower() {
        powerState = currentPower()
        say("info", "power: ${powerState.code()} at start")
        val r = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) = onPowerChanged(intent?.action ?: "no action")
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
        }
        try {
            if (Build.VERSION.SDK_INT >= 33) registerReceiver(r, filter, RECEIVER_NOT_EXPORTED) else registerReceiver(r, filter)
            powerReceiver = r
        } catch (e: RuntimeException) {
            say("error", "screen and doze changes are not tracked: the power state stays ${powerState.code()}", e)
        }
    }

    private fun untrackPower() {
        powerReceiver?.let {
            try {
                unregisterReceiver(it)
            } catch (e: IllegalArgumentException) {
                say("warn", "power receiver was not registered: $e")
            }
        }
        powerReceiver = null
        cancelWakeAlarm()
        wakeLock?.let { if (it.isHeld) it.release() }
    }

    private fun onPowerChanged(why: String) {
        val was = powerState
        val now = currentPower()
        if (now == was) return
        powerState = now
        say("info", "power: ${was.code()} -> ${now.code()} ($why); next check in " +
            "${checkDelay(now, params, powerParams) / 1000} s of awake time")
        if (now == PowerState.AWAKE) {
            cancelWakeAlarm()
            catchUp("screen on")
        } else {
            scheduleWakeAlarm()
        }
    }

    /**
     * После сна (экран включился, будильник): просроченное по часам с учётом сна — сразу. Таймеры Handler идут по
     * времени бодрствования и во сне стоят: без этого после ночи проверка и лента ждали бы ещё минуты бодрствования.
     */
    private fun catchUp(why: String) {
        if (machine.state !is VpnState.Connected) return
        val v = running ?: return
        val o = overdue(SystemClock.elapsedRealtime(), lastCheckAt, params.checkIntervalMillis, lastFeedAt, pollMinutes(v) * 60_000L)
        if (o.feed) {
            say("info", "$why: the feed update is overdue: requesting it now")
            refreshFeed(null, 0, "poll")
        }
        if (o.check) {
            say("info", "$why: the check of the current endpoint is overdue: checking now")
            main.removeCallbacks(checkTask)
            check()
        }
    }

    private fun wakeIntent(): PendingIntent = PendingIntent.getBroadcast(
        this, 0, Intent(this, WakeCheckReceiver::class.java).setAction(ACTION_WAKE_CHECK),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    /**
     * Будильник «Проверять подключение во сне» ([wakeAlarmDelay]): setAndAllowWhileIdle — Android будит телефон и в
     * Doze, но не чаще раза в ~9 мин; точный будильник (SCHEDULE_EXACT_ALARM) не нужен. Уже поставлен — не трогаем.
     */
    private fun scheduleWakeAlarm() {
        val s = machine.state
        val delay = wakeAlarmDelay(powerState, settings.checksWhileAsleep, s is VpnState.Connected || s is VpnState.Checking, powerParams)
        if (delay == null) {
            cancelWakeAlarm()
            return
        }
        if (wakeAlarmAt != null) return
        val am = getSystemService(AlarmManager::class.java) ?: run {
            say("error", "alarm manager is not available: no checks while the phone sleeps")
            return
        }
        val at = SystemClock.elapsedRealtime() + delay
        am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, at, wakeIntent())
        wakeAlarmAt = at
        say("info", "checks while asleep: wake alarm in ${delay / 1000} s")
    }

    private fun cancelWakeAlarm() {
        if (wakeAlarmAt == null) return
        wakeAlarmAt = null
        getSystemService(AlarmManager::class.java)?.cancel(wakeIntent())
            ?: say("error", "alarm manager is not available: the wake alarm is not cancelled")
        say("info", "checks while asleep: wake alarm cancelled")
    }

    /**
     * Будильник сработал (WakeCheckReceiver, главный поток процесса :vpn): WakeLock не дольше
     * [PowerParams.wakeLockMillis], проверка текущего варианта и, если просрочено, лента; WakeLock снимается, как только
     * обе кончились. Затем — следующий будильник.
     */
    fun onWakeAlarm() {
        wakeAlarmAt = null
        val s = machine.state
        say("info", "wake alarm (checks while asleep): power=${powerState.code()} state=${s.name()}")
        if (s !is VpnState.Connected) {
            // Проверка или подбор уже идут, переподключение ждёт сеть: будильник — следующий, если он нужен.
            scheduleWakeAlarm()
            return
        }
        holdWake()
        val v = running
        val o = overdue(SystemClock.elapsedRealtime(), lastCheckAt, params.checkIntervalMillis, lastFeedAt, v?.let { pollMinutes(it) * 60_000L })
        if (o.feed) {
            wakeFeedPending = true
            refreshFeed(null, 0, "poll")
        }
        wakeCheckPending = true
        main.removeCallbacks(checkTask)
        check()
        scheduleWakeAlarm()
    }

    private fun holdWake() {
        val pm = getSystemService(PowerManager::class.java) ?: run {
            say("error", "power manager is not available: the check runs without a wake lock")
            return
        }
        val w = wakeLock ?: pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "tayra:wake-check").also {
            it.setReferenceCounted(false)
            wakeLock = it
        }
        // С пределом: даже если ответ не придёт, Android снимет WakeLock сам.
        w.acquire(powerParams.wakeLockMillis)
    }

    private fun releaseWakeIfDone() {
        if (wakeCheckPending || wakeFeedPending) return
        wakeLock?.let { if (it.isHeld) it.release() }
    }

    /** MSG_SET_SETTINGS: настройки службы от интерфейса — сохраняются и сразу действуют. */
    private fun setSettings(json: String?) {
        val next = try {
            ServiceSettings.fromJson(JSONObject(json ?: throw org.json.JSONException("no settings")))
        } catch (e: org.json.JSONException) {
            say("error", "vpn service settings from the interface are not valid (${e.javaClass.simpleName}): ignored")
            return
        }
        if (next == settings) return
        try {
            settingsStore.save(next)
        } catch (e: IOException) {
            say("error", "vpn service settings are not saved: they work until the service restarts", e)
        }
        val retentionChanged = next.logRetentionDays != settings.logRetentionDays
        val noticeChanged = next.blockNotice != settings.blockNotice
        settings = next
        say("info", "vpn service settings changed: ${next.describe()}")
        if (retentionChanged) {
            serviceLog.setRetentionDays(next.logRetentionDays)
            journal.setRetentionDays(next.logRetentionDays)
        }
        scheduleWakeAlarm()
        // Канал уведомления блокировки — сразу, без переподключения.
        if (noticeChanged && foreground) notes.updateStatus(machine.state, running?.variant(current), blockStatus)
    }

    // ---------- Проверки блокировок (Ф2-3; BlockChecks.kt, docs/07, «Проверки блокировок») ----------

    /**
     * Проверить, что блокирует сеть, у не ответивших [keys] ([why]: connect, check, select). Главный поток; сами
     * проверки — на потоке tayra-block мимо туннеля, подбор и переключение их не ждут. Выключено в настройках, туннеля
     * нет или вход недавно проверен — строка в журнале, проверки нет.
     */
    private fun checkBlocked(keys: List<String>, why: String) {
        if (keys.isEmpty()) return
        if (!settings.blockChecks) {
            say("info", "block checks are off in the settings: ${keys.size} endpoint(s) not checked ($why)")
            return
        }
        val t = tunnel
        val view = running
        if (t == null || view == null) {
            say("info", "block check ($why) skipped: no tunnel")
            return
        }
        val a = blockLimiter.admit(keys, System.currentTimeMillis())
        for ((k, reason) in a.skipped) say("info", "block check of $k ($why) skipped: $reason")
        val network = reportNetworkType(underlying?.let { describe(it) }?.type)
        val episode = blockEpisode
        for (key in a.run) {
            val v = view.variant(key)
            if (v == null) {
                blockLimiter.done(key)
                continue
            }
            say("info", "block check of $key started ($why)")
            blockThread.go {
                val result = try {
                    BlockCheckResult.parse(t.blockCheck(key, blockParams.coreOptions()))
                } catch (e: org.json.JSONException) {
                    say("error", "block check of $key: the core answered in a form this version does not understand", e)
                    null
                } catch (e: Throwable) {
                    say("warn", "block check of $key failed: code=${coreErrorCode(e.message)}")
                    null
                }
                main.post {
                    blockLimiter.done(key)
                    if (result != null) onBlockResult(result, v, network, episode)
                }
            }
        }
    }

    /**
     * Итог проверок: вывод — «Авто» и строка журнала службы (всегда), итог — интерфейсу для отчёта панели (всегда);
     * запись журнала переключений и текст на экране отказа — по правилу [blockNotices] (один итог на отказ, «не
     * определено» — только при отказе VPN, «IP или порт» — при повторе); не показанный — строкой журнала с причиной.
     */
    private fun onBlockResult(r: BlockCheckResult, v: Variant, network: String, episode: Long) {
        val now = System.currentTimeMillis()
        say("info", r.line())
        blockVerdicts.add(r, now)
        if (r.verdict == BlockVerdict.PROTOCOL_RESET) {
            say("info", "auto: ${r.affected.size} endpoint(s) of the profile ${v.profile} go last on this network for " +
                "${blockParams.verdictTtlMillis / 1000} s (block_verdict_ttl_s): the provider resets this protocol")
        }
        val s = machine.state
        val via = running?.variant(current)?.takeIf { s is VpnState.Connected || s is VpnState.Checking }
        pendingReports.add(PendingBlockReport.of(r, v, now, network, via?.profile ?: ""))
        when (val d = blockNotices.decide(r, episode, BlockShowState.of(s), network, now)) {
            BlockShow.Show -> showBlock(r, v, now)
            is BlockShow.Hold -> {
                say("info", "block check ${r.key}: verdict ${r.verdict} held: ${d.why}")
                // Первое отложенное в этом отказе: больше одного всё равно не покажется.
                if (heldBlock?.episode != episode) heldBlock = HeldBlock(episode, r, v, now)
            }
            is BlockShow.Hide -> say("info", "block check ${r.key}: verdict ${r.verdict} not shown: ${d.why}")
        }
        pushState()
    }

    /** Итог виден пользователю: запись журнала переключений и текст на экране отказа (lastBlock). */
    private fun showBlock(r: BlockCheckResult, v: Variant, at: Long) {
        val s = machine.state
        val via = running?.variant(current)?.takeIf { s is VpnState.Connected || s is VpnState.Checking }
        lastBlock = Triple(r, v, at)
        val reached = r.checks.count { it.result == "ok" || it.result == "tls_error" }
        journal.add(SwitchRecord(at, VariantRef.of(v), via?.let { VariantRef.of(it) }, SwitchReason.BLOCK_CHECK,
            r.checks.count { it.result != "skipped" }, reached, null, BlockVerdict.code(r.verdict)))
    }

    /**
     * Отказ кончился ([to] — подключено, отказ или выключено): отложенное «не определено» показывается только при отказе
     * VPN (если по отказу ещё ничего не показано), иначе — строкой журнала; итоги следующих проверок — уже другого отказа.
     */
    private fun endBlockEpisode(to: VpnState) {
        heldBlock?.let { h ->
            heldBlock = null
            if (to is VpnState.Failed && blockNotices.claim(h.episode)) {
                say("info", "block check ${h.result.key}: held verdict ${h.result.verdict} shown: the vpn failed")
                showBlock(h.result, h.variant, h.at)
            } else {
                say("info", "block check ${h.result.key}: held verdict ${h.result.verdict} not shown: the failure ended in ${to.name()}")
            }
        }
        blockEpisode++
    }

    private fun ackBlockReports(json: String?) {
        val ids = try {
            val a = JSONArray(json ?: throw org.json.JSONException("no ids"))
            List(a.length()) { a.getString(it) }
        } catch (e: org.json.JSONException) {
            say("error", "block report acknowledgement from the interface is not valid (${e.javaClass.simpleName}): ignored")
            return
        }
        pendingReports.ack(ids)
    }

    // ---------- Защита от утечек (Ф1-10; docs/07, «Защита от утечек») ----------

    /**
     * Постоянная VPN и «Блокировать соединения без VPN» глазами Android (VpnService.isAlwaysOn, isLockdownEnabled,
     * Android 10+): только про Tayra — включена ли постоянная VPN у другого приложения и кого Android пускает мимо
     * блокировки, приложению не узнать. Отказ системы — null со строкой в журнале (интерфейс пишет «неизвестно»).
     */
    private fun leakProtection(): JSONObject? = try {
        JSONObject().put("always_on", isAlwaysOn).put("lockdown", isLockdownEnabled)
    } catch (e: RuntimeException) {
        say("error", "always-on vpn state is not available", e)
        null
    }

    private fun logLeakProtection(why: String) {
        val l = leakProtection() ?: return
        say("info", "leak protection ($why): always_on=${l.getBoolean("always_on")} lockdown=${l.getBoolean("lockdown")}")
    }

    // ---------- Плитка быстрых настроек (VpnTileService.kt) ----------

    /** Нажатие плитки в том же процессе: подключить или отключить (строка в журнале с источником tile). */
    fun tileToggle(on: Boolean) = if (on) connect("tile") else disconnect("tile")

    // ---------- Передний план, состояние для интерфейса ----------

    /** Служба становится запущенной (и переднего плана) — так туннель живёт без интерфейса. */
    private fun startSelfForeground() {
        try {
            startForegroundService(Intent(this, TayraVpnService::class.java).setAction(ACTION_FOREGROUND))
        } catch (e: Throwable) {
            // Android 12+ может запретить запуск из фона; туннель держит привязка системы к VPN-службе.
            say("error", "foreground start is not allowed: the vpn works while the system keeps the vpn service bound", e)
        }
    }

    private fun startForegroundNow() {
        val n = notes.foregroundStatus(machine.state, running?.variant(current), blockStatus)
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(VpnNotifications.ID_STATUS, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
            } else {
                startForeground(VpnNotifications.ID_STATUS, n)
            }
            foreground = true
        } catch (e: Throwable) {
            notes.statusRemoved()
            say("error", "startForeground failed: no status notification", e)
        }
    }

    private fun stopForegroundNow() {
        if (!foreground) return
        val st = machine.state
        if ((st == VpnState.Disconnected || st is VpnState.Failed) && (blockKeepsForeground() || holdWanted())) {
            // Блокирующий VPN или пауза при постоянной VPN держат интерфейс: служба остаётся на переднем плане с их
            // уведомлением (без него Android мог бы завершить службу, и интерфейс пропал бы).
            notes.updateStatus(st, null, blockStatus)
            return
        }
        notes.statusRemoved()
        stopForeground(STOP_FOREGROUND_REMOVE)
        foreground = false
        // Привязанный интерфейс держит службу и дальше; без него она останавливается.
        stopSelf()
    }

    /** JSON подбора для интерфейса (VpnIpc.KEY_VIEW): без адресов и ключей. */
    private fun view(): JSONObject {
        val v = running ?: feed
        val o = JSONObject()
        current?.takeIf { running != null }?.let { o.put("current", it) }
        o.put("protocol_pinned", v?.choice?.protocolAuto == false)
        o.put("place_pinned", v?.choice?.placeAuto == false)
        o.put("revertible", previous != null && running != null)
        val list = JSONArray()
        for (x in v?.variants.orEmpty()) {
            val e = JSONObject()
                .put("key", x.key).put("node", x.node).put("country", x.country).put("city", x.city)
                .put("profile", x.profile).put("label", x.label).put("choice_place", x.choicePlace)
                .put("choice_protocol", x.choiceProtocol).put("status", x.status)
            probes[x.key]?.let { p ->
                val j = JSONObject().put("ok", p.ok).put("at", p.atMillis)
                p.millis?.let { j.put("millis", it) }
                p.code?.let { j.put("code", it) }
                e.put("probe", j)
            }
            list.put(e)
        }
        o.put("variants", list)
        // Итог проверок блокировки — не переключение: «последний переход» — последняя запись другой причины.
        journal.list().lastOrNull { it.reason != SwitchReason.BLOCK_CHECK }?.let { o.put("last_switch", it.toJson()) }
        lastBlock?.let { (b, v, at) ->
            o.put("block_check", JSONObject().put("verdict", b.verdict).put("at", at).put("key", v.key)
                .put("label", v.label).put("country", v.country).put("city", v.city))
        }
        settingsApply?.let { o.put("settings_apply", it) }
        blockStatus?.let { o.put("blocking", it.toJson()) }
        holdStatus?.let { o.put("hold", it.toJson()) }
        if (handedOver) o.put("handed_over", true)
        connectStep?.takeIf { machine.state == VpnState.Connecting }?.let { o.put("connect_step", it.code) }
        return o
    }

    private var pushPending = false
    private val pushTask = Runnable { pushNow() }

    /**
     * Состояние интерфейсу — не чаще раза в [PUSH_COALESCE_MS]: полный замер даёт итог за итогом, и без этого интерфейс
     * перестраивал бы экран на каждый (подтормаживание). Переходы автомата уходят сразу ([pushNow]).
     */
    private fun pushState() {
        if (pushPending) return
        pushPending = true
        main.postDelayed(pushTask, PUSH_COALESCE_MS)
    }

    private fun pushNow() {
        main.removeCallbacks(pushTask)
        pushPending = false
        val s = machine.state
        val m = view().toString()
        for (c in clients.toList()) send(c, VpnIpc.stateMessage(s, m))
        if (foreground) notes.updateStatus(s, running?.variant(current), blockStatus)
    }

    private fun onTransition(t: Transition) {
        val to = t.to
        if (to == null) {
            say("warn", "vpn transition rejected: ${t.rejected}")
            return
        }
        if (t.invisible) {
            // Начало и конец регулярной проверки работающего туннеля: снаружи ничего не изменилось — ни строки перехода,
            // ни сообщения интерфейсу (итог проверки — строкой в check(); docs/07, «Фоновая проверка не видна»).
            applyPendingWhenConnected(to)
            return
        }
        val code = (to as? VpnState.Failed)?.let { " code=${it.code} action=${it.action.code}" } ?: ""
        val quiet = if ((t.from as? VpnState.Checking)?.quiet == true) " (after a routine check)" else ""
        say("info", "vpn transition: ${t.from.name()} --${t.event.name()}--> ${to.name()}$code$quiet")
        if (to != VpnState.Connecting) connectStep = null
        if (to is VpnState.Connected || to is VpnState.Failed || to == VpnState.Disconnected) endBlockEpisode(to)
        pushNow()
        TileHub.publish(to)
        noticesAfter(t.from, to)
        applyPendingWhenConnected(to)
    }

    /** Новая лента ждала конца проверки или подбора: применить, когда снова «подключено». */
    private fun applyPendingWhenConnected(to: VpnState) {
        val p = pendingApply
        if (p != null && to is VpnState.Connected) {
            pendingApply = null
            val r = runId
            main.post { if (r == runId) applyFeedWhileConnected(p) }
        }
    }

    /**
     * Информационные уведомления после перехода автомата (NoticeRules.kt): «подключено» (кроме конца регулярной
     * проверки — там ничего не изменилось), «не подключено», отказ. Блокировка при подключении не нужна — уведомление
     * «блокировка не действует» снимается тем же правилом, и при следующем отказе оно может появиться снова.
     */
    private fun noticesAfter(from: VpnState, to: VpnState) {
        when {
            to is VpnState.Connected && from !is VpnState.Checking -> {
                notes.settle(NoticeEvent.VPN_CONNECTED)
                blockProblemShown = null
            }
            to == VpnState.Disconnected -> notes.settle(NoticeEvent.VPN_OFF)
            to is VpnState.Failed -> notes.settle(NoticeEvent.VPN_FAILED, to.code)
        }
    }

    private fun send(client: Messenger, msg: Message) {
        try {
            client.send(msg)
        } catch (e: RemoteException) {
            // Процесс интерфейса умер: клиента больше нет, туннель от этого не зависит.
            say("warn", "message not delivered, client removed: $e")
            clients.remove(client)
        }
    }

    /** Отказ службы с кодом: текст начинается с кода, как у ошибок ядра (coreErrorCode). */
    private class CoreFailure(code: String, detail: String) : Exception("$code: $detail")

    companion object {
        private const val TAG = "TayraVpn"
        private const val CORE_TAG = "TayraCore"

        /** Своё действие: служба становится запущенной (передний план) на время подключения. */
        const val ACTION_FOREGROUND = "com.tayravpn.app.vpn.FOREGROUND"

        /** Подключить после обновления приложения (PackageReplacedReceiver). */
        const val ACTION_RESTORE_AFTER_UPDATE = "com.tayravpn.app.vpn.RESTORE_AFTER_UPDATE"

        /** «Вернуть» из уведомления о переключении. */
        const val ACTION_REVERT = "com.tayravpn.app.vpn.REVERT"

        /** «Отключить» (и «Отменить», пока идёт подключение) из постоянного уведомления. */
        const val ACTION_DISCONNECT = "com.tayravpn.app.vpn.DISCONNECT"

        /** «Подключить» из постоянного уведомления, когда VPN не подключён (уведомление осталось: ожидание сети). */
        const val ACTION_CONNECT = "com.tayravpn.app.vpn.CONNECT"

        /** «Подключить» с плитки, когда службы в процессе ещё нет (startForegroundService). */
        const val ACTION_TILE_CONNECT = "com.tayravpn.app.vpn.TILE_CONNECT"

        /** «Подключаться при включении телефона» (BootReceiver; AutoStart.kt). */
        const val ACTION_CONNECT_ON_BOOT = "com.tayravpn.app.vpn.CONNECT_ON_BOOT"

        /** Источник «Подключить», когда Android запускает Tayra как постоянную VPN (SERVICE_INTERFACE). */
        private const val ALWAYS_ON = "always-on"

        /** Источник «Отключить» при выходе из аккаунта или удалении устройства (clearSource): без паузы. */
        private const val SIGN_OUT = "sign-out"

        /** Блокировка приложений без VPN (BootReceiver, AfterUpdate; AppBlock.kt). */
        const val ACTION_BLOCK = "com.tayravpn.app.vpn.BLOCK"

        /** MTU блокирующего TUN: пакеты из него никто не читает, размер не важен — обычный Ethernet. */
        const val BLOCK_MTU = 1500

        /** Будильник «Проверять подключение во сне» (WakeCheckReceiver). */
        const val ACTION_WAKE_CHECK = "com.tayravpn.app.vpn.WAKE_CHECK"

        /** Работающая служба в процессе :vpn — для плитки и будильника (тот же процесс, главный поток). */
        @Volatile private var live: WeakReference<TayraVpnService>? = null

        fun live(): TayraVpnService? = live?.get()

        /** Ленты нет и спросить её не у кого: интерфейс ещё не передал источник (вход, устройство). */
        const val FEED_SOURCE_MISSING = "feed_source_missing"

        /**
         * Резолвер DNS через туннель (решение Д8): DoH Cloudflare по IP. Настройка с явным значением; экран настройки —
         * Ф1-7 (до него значение — это, и оно пишется в журнал при запуске).
         */
        const val DNS_RESOLVER = "https://1.1.1.1/dns-query"

        /** Адрес замера — тот же, что у панели для Xray-приложений (VPN-system XrayProbeURL): 204 без тела. */
        const val PROBE_URL = "http://www.gstatic.com/generate_204"

        /** Срок замера, мс. */
        const val PROBE_TIMEOUT_MS = 10_000

        /** Уровень журнала движков: warn — без строк о каждом соединении. */
        const val CORE_LOG_LEVEL = "warn"

        /** Сколько подключение ждёт сеть телефона (после перезагрузки сеть появляется не сразу). */
        const val NETWORK_WAIT_MS = 30_000L

        /**
         * Сколько подключение ждёт ответа на запрос ленты, если сохранённая лента есть (docs/07, «Лента в службе»): обычный
         * ответ — доли секунды; не ответила — подключение с сохранённой, новая применяется после. Без сохранённой ленты
         * подключение ждёт ответа (подключаться не по чему). Полевой отчёт 0.1.5: запрос ленты держал подключение 20 с.
         */
        const val CONNECT_FEED_WAIT_MS = 3_000L

        /** Ожидание дольше этого — строка в журнале с длительностью (правила проекта, «ничего не происходит молча»). */
        const val SLOW_STEP_MS = 1_000L

        /** Код ошибки от интерфейса (MSG_CONNECT_FAILED): постоянный код docs/05-errors.md, не текст. */
        private val CODE_PATTERN = Regex("[a-z0-9_]{1,64}")

        /** Не чаще — состояние подбора интерфейсу (итоги замеров собираются в одно сообщение). */
        const val PUSH_COALESCE_MS = 250L

        private fun JSONObject.strings(name: String): List<String> {
            val a: JSONArray = getJSONArray(name)
            return List(a.length()) { a.getString(it) }
        }
    }
}
