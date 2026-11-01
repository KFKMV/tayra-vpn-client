package com.tayravpn.app.vpn

/**
 * Плитка быстрых настроек (VpnTileService.kt): вид и действие по нажатию — по состоянию службы. Правила здесь, чтобы
 * их проверяли unit-тесты на JVM.
 */
enum class TileLook {
    /** VPN работает (и проверяется, подбирает вариант, переподключается): плитка включена. */
    ON,

    /** Подключается или отключается: плитка включена, подпись «Подключение…» / «Отключение…». */
    BUSY,

    /** Не подключено или отказ: плитка выключена. */
    OFF,
}

fun tileLook(s: VpnState): TileLook = when (s) {
    is VpnState.Connected, is VpnState.Checking, VpnState.Selecting, VpnState.Reconnecting -> TileLook.ON
    VpnState.Connecting, VpnState.Probing, VpnState.Disconnecting -> TileLook.BUSY
    VpnState.Disconnected, is VpnState.Failed -> TileLook.OFF
}

enum class TileAction {
    /** Подключить (служба — startForegroundService, ACTION_TILE_CONNECT). */
    CONNECT,

    /** Отключить; пока идёт подключение — отменить его (как «Отменить» в уведомлении). */
    DISCONNECT,

    /** Нет разрешения VPN: его даёт только окно Android из приложения — открыть приложение. */
    OPEN_APP_PERMISSION,

    /** Нет входа (служба не знает источник ленты): открыть приложение. */
    OPEN_APP_SIGN_IN,

    /** Идёт отключение: ждать (нажатие ничего не меняет, строка в журнале). */
    WAIT,
}

/**
 * Действие нажатия. [permissionNeeded] — `VpnService.prepare(context) != null`; [signedIn] — у службы есть источник
 * ленты (FeedStore.source). Они важны только для подключения.
 */
fun tileAction(s: VpnState, permissionNeeded: Boolean, signedIn: Boolean): TileAction = when (tileLook(s)) {
    TileLook.ON -> TileAction.DISCONNECT
    TileLook.BUSY -> if (s == VpnState.Disconnecting) TileAction.WAIT else TileAction.DISCONNECT
    TileLook.OFF -> when {
        permissionNeeded -> TileAction.OPEN_APP_PERMISSION
        !signedIn -> TileAction.OPEN_APP_SIGN_IN
        else -> TileAction.CONNECT
    }
}

/** Нужно ли знать вход и разрешение VPN (они читаются только для выключенной плитки: чтение источника — Keystore). */
fun tileNeedsPrerequisites(s: VpnState): Boolean = tileLook(s) == TileLook.OFF
