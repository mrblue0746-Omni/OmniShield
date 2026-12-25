package com.omnishield.app

import com.omnishield.app.core.DomainRuleMatcher
import com.omnishield.app.core.DomainRuleMode
import com.omnishield.app.core.ShieldConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DomainRuleTest {

    @Test
    fun excludeModeSkipsExactSubdomainsAndWildcardsWhileAllowingOthers() {
        val rules = """
            # Internal hosts
            bank.example
            *.corp.local.
            192.168.1.1
        """.trimIndent()
        val config = ShieldConfig(
            domainRuleMode = DomainRuleMode.ALL_EXCEPT_EXCLUDED,
            domainRulesRaw = rules
        )

        assertEquals(listOf("bank.example", "corp.local"), config.parsedDomainRules())
        assertFalse(config.shouldBypassDomain("bank.example"))
        assertFalse(config.shouldBypassDomain("login.bank.example"))
        assertFalse(config.shouldBypassDomain("API.CORP.LOCAL."))
        assertTrue(config.shouldBypassDomain("notbank.example"))
        assertTrue(config.shouldBypassDomain("wikipedia.org"))
        // IP literals are skipped from domain rules (bypass remains enabled in exclude mode)
        assertTrue(config.shouldBypassDomain("192.168.1.1"))
    }

    @Test
    fun includeOnlyModeMatchesOnlyListedDomainsAndSubdomains() {
        val config = ShieldConfig(
            domainRuleMode = DomainRuleMode.ONLY_INCLUDED,
            domainRulesRaw = "*.blocked.example\n# comment\nnews.test"
        )

        assertTrue(config.shouldBypassDomain("blocked.example"))
        assertTrue(config.shouldBypassDomain("sub.blocked.example"))
        assertTrue(config.shouldBypassDomain("www.news.test"))
        assertFalse(config.shouldBypassDomain("other.example"))
        assertFalse(config.shouldBypassDomain("1.1.1.1"))
        assertFalse(config.shouldBypassDomain("[2001:4860:4860::8888]"))
    }

    @Test
    fun isIpLiteralDetectsIpv4AndIpv6() {
        assertTrue(DomainRuleMatcher.isIpLiteral("127.0.0.1"))
        assertTrue(DomainRuleMatcher.isIpLiteral("1.1.1.1"))
        assertTrue(DomainRuleMatcher.isIpLiteral("2606:4700:4700::1111"))
        assertTrue(DomainRuleMatcher.isIpLiteral("[::1]"))
        assertFalse(DomainRuleMatcher.isIpLiteral("999.0.0.1"))
        assertFalse(DomainRuleMatcher.isIpLiteral("cloudflare-dns.com"))
    }
}
