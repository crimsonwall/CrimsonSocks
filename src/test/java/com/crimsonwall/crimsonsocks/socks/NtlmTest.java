package com.crimsonwall.crimsonsocks.socks;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;

class NtlmTest {

    @Test
    void createsType1AndType3Messages() {
        String type1 = Ntlm.createType1();
        byte[] t1 = Base64.getDecoder().decode(type1);
        assertEquals("NTLMSSP", new String(t1, 0, 7, StandardCharsets.US_ASCII));
        assertEquals(1, t1[8]);

        // Minimal synthetic Type 2 challenge (flags, 8-byte challenge, empty target info)
        byte[] type2 = new byte[48];
        System.arraycopy("NTLMSSP\0".getBytes(StandardCharsets.US_ASCII), 0, type2, 0, 8);
        type2[8] = 2;
        type2[20] = (byte) 0x01;
        type2[21] = (byte) 0x82;
        type2[22] = (byte) 0x08;
        type2[23] = (byte) 0x20;
        for (int i = 0; i < 8; i++) {
            type2[24 + i] = (byte) (i + 1);
        }
        String type3 = Ntlm.createType3(
                Base64.getEncoder().encodeToString(type2), "DOMAIN\\user", "Password123");
        byte[] t3 = Base64.getDecoder().decode(type3);
        assertEquals("NTLMSSP", new String(t3, 0, 7, StandardCharsets.US_ASCII));
        assertEquals(3, t3[8]);
        assertTrue(t3.length > 64);
    }
}
