package com.crimsonwall.crimsonsocks.inspect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class ProtocolSnifferTest {

    @Test
    void detectsCommonProtocols() {
        assertEquals("HTTP", ProtocolSniffer.detect(
                "GET / HTTP/1.1\r\n".getBytes(StandardCharsets.US_ASCII)).getProtocol());
        assertEquals("SSH", ProtocolSniffer.detect(
                "SSH-2.0-OpenSSH_9.0\r\n".getBytes(StandardCharsets.US_ASCII)).getProtocol());
        assertEquals("SMTP", ProtocolSniffer.detect(
                "EHLO client\r\n".getBytes(StandardCharsets.US_ASCII)).getProtocol());
        assertEquals("IMAP", ProtocolSniffer.detect(
                "* OK IMAP ready\r\n".getBytes(StandardCharsets.US_ASCII)).getProtocol());
        byte[] quic = new byte[] {(byte) 0xC3, 0, 0, 0, 1, 0};
        ProtocolSniffer.Info info = ProtocolSniffer.detect(quic);
        assertNotNull(info);
        assertEquals("QUIC", info.getProtocol());
    }
}
