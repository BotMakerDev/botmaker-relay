// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AccountOriginsTest {

    @Test
    void unsetAllowsTheWebsiteThePilotPageAndTheApp() {
        AccountOrigins origins = AccountOrigins.parse(null);
        assertTrue(origins.allows("https://botmakerhub.com"));
        assertTrue(origins.allows("https://www.botmakerhub.com"));
        assertTrue(origins.allows("https://botmakerdev.github.io"));
        assertTrue(origins.allows("https://pilot.botmakerhub.com"));
        assertTrue(origins.allows("https://localhost"), "the BotPilot app's WebView");
        assertTrue(AccountOrigins.parse("  ").allows("https://botmakerhub.com"), "blank is unset");
    }

    @Test
    void noOriginIsStudioOrTheAppAndPasses() {
        assertTrue(AccountOrigins.parse("https://a.test").allows(null));
    }

    @Test
    void otherOriginsAreRefused() {
        AccountOrigins origins = AccountOrigins.parse(null);
        assertFalse(origins.allows("https://evil.example"));
        assertFalse(origins.allows("https://botmakerhub.com.evil.example"));
        assertFalse(origins.allows("http://botmakerhub.com"), "plain http is another origin");
        assertFalse(origins.allows("https://botmakerhub.com/"), "exact match");
        assertFalse(origins.allows("null"), "a sandboxed frame or file page");
    }

    @Test
    void setReplacesTheDefaultsTrimmed() {
        AccountOrigins origins = AccountOrigins.parse(" https://a.test , https://b.test ,");
        assertTrue(origins.allows("https://b.test"));
        assertFalse(origins.allows("https://botmakerhub.com"));
    }

    @Test
    void readFromTheEnvironment() {
        Map<String, String> env = Map.of("RELAY_DB_URL", "jdbc:postgresql://localhost/relay", "RELAY_DB_USER", "relay",
                "RELAY_DB_PASSWORD_FILE", "/run/secrets/db", "RELAY_ACCOUNT_ORIGINS", "https://a.test");
        AccountOrigins origins = RelayConfig.fromEnv(env).accountOrigins();
        assertTrue(origins.allows("https://a.test"));
        assertFalse(origins.allows("https://botmakerhub.com"));
    }
}
