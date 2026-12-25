package com.omnishield.app.core

data class VpnAppRulePlan(
    val allowedPackages: Set<String>,
    val disallowedPackages: Set<String>,
    val fallbackReason: String? = null
)

/**
 * Computes mutually exclusive allowed vs disallowed package sets for Android VpnService.Builder
 * (Android forbids invoking both addAllowedApplication and addDisallowedApplication).
 */
object VpnAppRuleResolver {
    fun resolve(
        mode: VpnAppRuleMode,
        selectedPackages: Set<String>,
        installedPackages: Set<String>,
        selfPackage: String
    ): VpnAppRulePlan {
        return when (mode) {
            VpnAppRuleMode.ALL_EXCEPT_EXCLUDED -> {
                val filtered = selectedPackages.intersect(installedPackages)
                val disallowed = filtered + selfPackage
                VpnAppRulePlan(
                    allowedPackages = emptySet(),
                    disallowedPackages = disallowed,
                    fallbackReason = null
                )
            }
            VpnAppRuleMode.ONLY_INCLUDED -> {
                if (selectedPackages.isEmpty()) {
                    return VpnAppRulePlan(
                        allowedPackages = emptySet(),
                        disallowedPackages = setOf(selfPackage),
                        fallbackReason = "Include-only app list is empty; falling back to all apps except OmniShield."
                    )
                }
                val filtered = selectedPackages.intersect(installedPackages) - selfPackage
                if (filtered.isEmpty()) {
                    val onlySelf = selectedPackages == setOf(selfPackage)
                    val reason = if (onlySelf) {
                        "Include-only app list contained only OmniShield (excluded to prevent loops); falling back to all apps except OmniShield."
                    } else {
                        "No selected include-only apps are installed; falling back to all apps except OmniShield."
                    }
                    return VpnAppRulePlan(
                        allowedPackages = emptySet(),
                        disallowedPackages = setOf(selfPackage),
                        fallbackReason = reason
                    )
                }
                VpnAppRulePlan(
                    allowedPackages = filtered,
                    disallowedPackages = emptySet(),
                    fallbackReason = null
                )
            }
        }
    }
}
