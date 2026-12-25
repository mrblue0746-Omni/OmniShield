package com.omnishield.app

import com.omnishield.app.core.VpnAppRuleMode
import com.omnishield.app.core.VpnAppRuleResolver
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnAppRuleResolverTest {
    private val selfPkg = "com.omnishield.app"
    private val installed = setOf(selfPkg, "org.browser.one", "com.chat.two", "com.maps.three")

    @Test
    fun excludeModeAlwaysIncludesSelfAndSelectedInstalledApps() {
        val plan = VpnAppRuleResolver.resolve(
            mode = VpnAppRuleMode.ALL_EXCEPT_EXCLUDED,
            selectedPackages = setOf("com.maps.three", "com.removed.app"),
            installedPackages = installed,
            selfPackage = selfPkg
        )
        assertTrue(plan.allowedPackages.isEmpty())
        assertEquals(setOf(selfPkg, "com.maps.three"), plan.disallowedPackages)
        assertNull(plan.fallbackReason)
    }

    @Test
    fun includeOnlyExcludesSelfAndLeavesDisallowedEmpty() {
        val plan = VpnAppRuleResolver.resolve(
            mode = VpnAppRuleMode.ONLY_INCLUDED,
            selectedPackages = setOf("org.browser.one", selfPkg),
            installedPackages = installed,
            selfPackage = selfPkg
        )
        assertEquals(setOf("org.browser.one"), plan.allowedPackages)
        assertTrue(plan.disallowedPackages.isEmpty())
        assertNull(plan.fallbackReason)
    }

    @Test
    fun emptyIncludeOnlySafelyFallsBackToExcludingSelf() {
        val plan = VpnAppRuleResolver.resolve(
            mode = VpnAppRuleMode.ONLY_INCLUDED,
            selectedPackages = emptySet(),
            installedPackages = installed,
            selfPackage = selfPkg
        )
        assertTrue(plan.allowedPackages.isEmpty())
        assertEquals(setOf(selfPkg), plan.disallowedPackages)
        assertNotNull(plan.fallbackReason)
    }

    @Test
    fun selfOnlyIncludeOnlySafelyFallsBackToExcludingSelf() {
        val plan = VpnAppRuleResolver.resolve(
            mode = VpnAppRuleMode.ONLY_INCLUDED,
            selectedPackages = setOf(selfPkg),
            installedPackages = installed,
            selfPackage = selfPkg
        )
        assertTrue(plan.allowedPackages.isEmpty())
        assertEquals(setOf(selfPkg), plan.disallowedPackages)
        assertNotNull(plan.fallbackReason)
    }
}
