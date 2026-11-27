package com.tayravpn.app.vpn

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import com.tayravpn.app.MainActivity
import com.tayravpn.app.R
import java.io.File
import java.util.concurrent.CopyOnWriteArraySet

/**
 * Состояние службы для плитки (тот же процесс :vpn, главный поток). Службы в процессе нет — VPN не работает, и это
 * «не подключено» по существу, а не подстановка: туннель живёт только в работающей службе.
 */
object TileHub {
    @Volatile
    var state: VpnState = VpnState.Disconnected
        private set

    private val listeners = CopyOnWriteArraySet<() -> Unit>()

    /** Плитка видит то же, что интерфейс: регулярная проверка работающего туннеля — «подключено» ([shown]). */
    fun publish(s: VpnState) {
        state = s.shown()
        for (l in listeners) l()
    }

    fun listen(l: () -> Unit) {
        listeners += l
    }

    fun unlisten(l: () -> Unit) {
        listeners -= l
    }
}

/**
 * Плитка быстрых настроек «Tayra VPN» (docs/07, «Плитка быстрых настроек»): одно нажатие подключает или отключает VPN.
 * В процессе :vpn — рядом со службой: состояние — из [TileHub], нажатие — [TayraVpnService.tileToggle]; службы ещё
 * нет — её запускает startForegroundService (ACTION_TILE_CONNECT). Нет разрешения VPN или нет входа — плитка открывает
 * приложение (окно разрешения Android и вход есть только там). Телефон заблокирован — сначала разблокировка
 * (unlockAndRun): VPN с экрана блокировки не выключить. Каждое нажатие — строка в журнале службы с источником tile.
 *
 * Включить и выключить плитку — системный редактор шторки (добавить или убрать её); отдельной настройки в приложении нет.
 */
class VpnTileService : TileService() {
    private val main = Handler(Looper.getMainLooper())
    private val serviceLog by lazy { ServiceLog.shared(File(noBackupFilesDir, "vpn")) }
    private val refresh: () -> Unit = { main.post { show() } }

    override fun onStartListening() {
        super.onStartListening()
        TileHub.listen(refresh)
        show()
    }

    override fun onStopListening() {
        TileHub.unlisten(refresh)
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        if (isLocked) {
            say("info", "tile: the phone is locked: unlocking first")
            unlockAndRun { decide() }
        } else {
            decide()
        }
    }

    private fun decide() {
        val s = TileHub.state
        if (!tileNeedsPrerequisites(s)) {
            act(tileAction(s, permissionNeeded = false, signedIn = true), s)
            return
        }
        val permissionNeeded = VpnService.prepare(this) != null
        // Источник ленты расшифровывается ключом Keystore — не на главном потоке.
        Thread({
            val signedIn = try {
                FeedStore(SecretStore(this), ::say).source() != null
            } catch (e: Exception) {
                say("error", "tile: the sign-in is not readable (${e.javaClass.simpleName}): opening the app")
                false
            }
            main.post { act(tileAction(TileHub.state, permissionNeeded, signedIn), TileHub.state) }
        }, "tayra-tile").start()
    }

    private fun act(a: TileAction, s: VpnState) {
        when (a) {
            TileAction.CONNECT -> {
                val live = TayraVpnService.live()
                say("info", "tile: connect requested while ${s.name()}${if (live == null) " (starting the vpn service)" else ""}")
                if (live != null) {
                    live.tileToggle(on = true)
                } else {
                    try {
                        startForegroundService(Intent(this, TayraVpnService::class.java).setAction(TayraVpnService.ACTION_TILE_CONNECT))
                    } catch (e: Exception) {
                        // Android не дал запустить службу из плитки: подключение — из приложения.
                        say("error", "tile: the vpn service did not start (${e.javaClass.simpleName}): opening the app")
                        openApp()
                    }
                }
            }
            TileAction.DISCONNECT -> {
                val live = TayraVpnService.live()
                if (live == null) {
                    say("warn", "tile: disconnect while ${s.name()}, but the vpn service is not running: nothing to stop")
                    TileHub.publish(VpnState.Disconnected)
                } else {
                    say("info", "tile: disconnect requested while ${s.name()}")
                    live.tileToggle(on = false)
                }
            }
            TileAction.OPEN_APP_PERMISSION -> {
                say("info", "tile: no vpn permission: opening the app (Android asks for it there)")
                openApp()
            }
            TileAction.OPEN_APP_SIGN_IN -> {
                say("info", "tile: not signed in (no feed source): opening the app")
                openApp()
            }
            TileAction.WAIT -> say("info", "tile: click while ${s.name()}: nothing to do")
        }
    }

    private fun openApp() {
        val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE))
            } else {
                @Suppress("DEPRECATION", "StartActivityAndCollapseDeprecated")
                startActivityAndCollapse(intent)
            }
        } catch (e: Exception) {
            say("error", "tile: the app did not open (${e.javaClass.simpleName})")
        }
    }

    private fun show() {
        val tile = qsTile ?: return
        val s = TileHub.state
        tile.label = getString(R.string.tile_label)
        tile.state = when (tileLook(s)) {
            TileLook.ON, TileLook.BUSY -> Tile.STATE_ACTIVE
            TileLook.OFF -> Tile.STATE_INACTIVE
        }
        tile.subtitle = getString(
            when {
                s == VpnState.Disconnecting -> R.string.tile_disconnecting
                s is VpnState.Failed -> R.string.tile_failed
                else -> when (tileLook(s)) {
                    TileLook.ON -> R.string.tile_on
                    TileLook.BUSY -> R.string.tile_connecting
                    TileLook.OFF -> R.string.tile_off
                }
            },
        )
        tile.updateTile()
    }

    private fun say(level: String, message: String) {
        when (level) {
            "error" -> Log.e(TAG, message)
            "warn" -> Log.w(TAG, message)
            else -> Log.i(TAG, message)
        }
        serviceLog.write(level, TAG, message)
    }

    private companion object {
        const val TAG = "TayraTile"
    }
}
