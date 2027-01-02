package org.bootfi.android

import org.bootfi.android.data.CloudflareApiProvisioner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

class CloudflareCleanDeployTest {
    @Test
    fun neutralScriptNameUsesSafeRandomizedPrefix() {
        val name = CloudflareApiProvisioner.generateNeutralScriptName(SecureRandom())
        assertTrue("Unexpected script name: $name", Regex("^edge-sync-[0-9a-f]{6}$").matches(name))
        assertFalse(name.contains("bootfi"))
        assertTrue(CloudflareApiProvisioner.isValidScriptName(name))
    }

    @Test
    fun safeServiceModulesExcludeAllRawSocketAndVlessModules() {
        val safe = CloudflareApiProvisioner.SAFE_SERVICE_MODULE_FILES.toSet()
        assertTrue("index_service.js" in safe)
        assertTrue("http_utils.js" in safe)
        assertTrue("relay_tg_ws.js" in safe)
        assertTrue("telemetry_do.js" in safe)
        assertFalse("session_do.js" in safe)
        assertFalse("net_guard.js" in safe)
        assertFalse("relay_vless.js" in safe)
        assertFalse("relay_wss.js" in safe)
        assertFalse("relay_xhttp.js" in safe)
        assertFalse("index.js" in safe)
        assertEquals(8, safe.size)

        val meta = CloudflareApiProvisioner.buildWorkerMetadataJson(
            kvNamespaceId = null,
            proxyIpFallback = null,
            includeInitialSqliteMigration = true,
            enableTrafficRelay = false,
        )
        assertTrue(meta.contains(""""main_module":"index_service.js""""))
        assertTrue(meta.contains(""""name":"STRICT_AUTH","text":"true""""))
        assertTrue(meta.contains(""""name":"TG_REQUIRE_SECRET","text":"true""""))
        assertTrue(meta.contains(""""name":"SERVICE_PROFILE","text":"clean""""))
    }
}
