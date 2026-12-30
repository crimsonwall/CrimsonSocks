/*
 * CrimsonSocks - SOCKS5 proxy server for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsonsocks.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class CrimsonSocksParamTest {

    @Test
    void passwordObfuscatorRoundTripsAndDoesNotStorePlainText() {
        String stored = CrimsonSocksParam.PasswordObfuscator.obfuscate("s3cret!");
        assertEquals("s3cret!", CrimsonSocksParam.PasswordObfuscator.deobfuscate(stored));
        assertFalse(stored.contains("s3cret!"));
        assertEquals("legacy", CrimsonSocksParam.PasswordObfuscator.deobfuscate("legacy"));
    }

    @Test
    void defaultsAreInspectWithTlsOff() {
        CrimsonSocksParam p = new CrimsonSocksParam();
        assertEquals("INSPECT", p.getInspectionMode());
        assertEquals(false, p.isTlsInterception());
        assertEquals("PASS_THROUGH", CrimsonSocksParam.INSPECT_PASS_THROUGH);
    }

    @Test
    void settersValidateInputs() {
        CrimsonSocksParam p = new CrimsonSocksParam();
        assertThrows(IllegalArgumentException.class, () -> p.setPort(0));
        assertThrows(IllegalArgumentException.class, () -> p.setBindAddress(" "));
        assertThrows(IllegalArgumentException.class, () -> p.setBindAddress("127.0.0.1 bad"));
        assertThrows(IllegalArgumentException.class, () -> p.setAuthMode("OTHER"));
        assertThrows(IllegalArgumentException.class, () -> p.setMaxCaptureBytes(-1));
        assertThrows(IllegalArgumentException.class, () -> p.setUpstreamMode("OTHER"));
    }
}
