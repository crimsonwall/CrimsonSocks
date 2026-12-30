/*
 * CrimsonSocks - SOCKS5 proxy server for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 */
package com.crimsonwall.crimsonsocks.config;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class HostRuleTest {

    @Test
    void defaultLocalhostRuleUsesFullMatch() {
        HostRule rule = HostRuleStorage.createDefaults().get(0);
        assertTrue(rule.matches("localhost"));
        assertTrue(rule.matches("127.0.0.1"));
        assertTrue(rule.matches("::1"));
        assertFalse(rule.matches("notlocalhost.example"));
        assertFalse(rule.matches("127.0.0.10"));
        assertFalse(rule.matches("evil-localhost"));
    }

    @Test
    void invalidPatternIsReported() {
        HostRule rule = new HostRule("bad", "(", true, true);
        assertFalse(rule.isValidPattern());
        assertFalse(rule.matches("anything"));
    }

    @Test
    void copyIsIndependent() {
        HostRule original = new HostRule("a", ".*\\.example\\.com", true, true);
        HostRule copy = original.copy();
        copy.setInspect(false);
        assertTrue(original.isInspect());
    }
}
