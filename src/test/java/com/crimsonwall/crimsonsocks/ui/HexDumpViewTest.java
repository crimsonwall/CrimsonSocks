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
package com.crimsonwall.crimsonsocks.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class HexDumpViewTest {

    @Test
    void formatsContinuousOffsetsAcrossChunks() {
        byte[] data = new byte[32];
        for (int i = 0; i < data.length; i++) {
            data[i] = (byte) ('A' + (i % 26));
        }
        String dump = HexDumpView.formatHexDump(data, 0, data.length);
        String[] lines = dump.split("\n");
        assertEquals(2, lines.length);
        assertTrue(lines[0].startsWith("00000000  "));
        assertTrue(lines[1].startsWith("00000010  "));
        assertTrue(lines[0].contains("|ABCDEFGHIJKLMNOP|"));
        assertTrue(lines[1].contains("|QRSTUVWXYZABCDEF|"));
    }

    @Test
    void formatsBaseOffsetForPagedView() {
        byte[] data = new byte[32];
        String dump = HexDumpView.formatHexDump(data, 0, data.length, 0x100);
        String[] lines = dump.split("\n");
        assertTrue(lines[0].startsWith("00000100  "));
        assertTrue(lines[1].startsWith("00000110  "));
    }

    @Test
    void shortFinalLineIsPadded() {
        String dump = HexDumpView.formatHexDump(new byte[] {0x41, 0x42, 0x43}, 0, 3);
        assertTrue(dump.startsWith("00000000  41 42 43 "));
        assertTrue(dump.endsWith("|ABC|\n"));
    }
}
