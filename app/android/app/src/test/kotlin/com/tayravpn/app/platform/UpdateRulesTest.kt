package com.tayravpn.app.platform

import android.content.pm.PackageInstaller
import org.junit.Assert.assertEquals
import org.junit.Test

class UpdateRulesTest {
    @Test
    fun installStatusCodes() {
        assertEquals("success", InstallStatus.codeOf(PackageInstaller.STATUS_SUCCESS))
        assertEquals("pending_user_action", InstallStatus.codeOf(PackageInstaller.STATUS_PENDING_USER_ACTION))
        assertEquals("update_install_aborted", InstallStatus.codeOf(PackageInstaller.STATUS_FAILURE_ABORTED))
        assertEquals("update_install_blocked", InstallStatus.codeOf(PackageInstaller.STATUS_FAILURE_BLOCKED))
        assertEquals("update_install_conflict", InstallStatus.codeOf(PackageInstaller.STATUS_FAILURE_CONFLICT))
        assertEquals("update_install_incompatible", InstallStatus.codeOf(PackageInstaller.STATUS_FAILURE_INCOMPATIBLE))
        assertEquals("update_install_invalid", InstallStatus.codeOf(PackageInstaller.STATUS_FAILURE_INVALID))
        assertEquals("update_install_storage", InstallStatus.codeOf(PackageInstaller.STATUS_FAILURE_STORAGE))
        // Общий отказ и незнакомые (новее этой сборки, например STATUS_FAILURE_TIMEOUT = 8) — общий код.
        assertEquals("update_install_failed", InstallStatus.codeOf(PackageInstaller.STATUS_FAILURE))
        assertEquals("update_install_failed", InstallStatus.codeOf(8))
        assertEquals("update_install_failed", InstallStatus.codeOf(42))
    }

    @Test
    fun samsungAutoBlockerHasItsOwnCode() {
        val blocked = PackageInstaller.STATUS_FAILURE_BLOCKED
        assertEquals(InstallStatus.AUTO_BLOCKER, InstallStatus.codeOf(blocked, "samsung", 34, null))
        assertEquals(InstallStatus.AUTO_BLOCKER, InstallStatus.codeOf(blocked, "Samsung", 35, "INSTALL_FAILED_ABORTED"))
        assertEquals(
            InstallStatus.AUTO_BLOCKER,
            InstallStatus.codeOf(PackageInstaller.STATUS_FAILURE, "samsung", 34, "Blocked by Auto Blocker"),
        )
        // Другой телефон, Samsung до One UI 6 и обычный отказ — прежние коды.
        assertEquals("update_install_blocked", InstallStatus.codeOf(blocked, "Google", 35, null))
        assertEquals("update_install_blocked", InstallStatus.codeOf(blocked, "samsung", 33, null))
        assertEquals("update_install_failed", InstallStatus.codeOf(PackageInstaller.STATUS_FAILURE, "samsung", 34, "parse error"))
    }

    @Test
    fun certificateDigestIsLowercaseHex() {
        // sha256("test cert") — тот же «сертификат», что у векторов списка версий (app/test/fixtures/release_list).
        assertEquals(
            "8ec0a2ba81d379b57931b11b8d88a4ed0ed86f07bf43008160388f6a6bd59576",
            CertDigest.sha256Hex("test cert".toByteArray()),
        )
    }
}
