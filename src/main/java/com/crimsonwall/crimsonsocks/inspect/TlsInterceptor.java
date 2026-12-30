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
package com.crimsonwall.crimsonsocks.inspect;

import io.netty.buffer.ByteBuf;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * TLS interception utilities: bounds-checked ClientHello parsing and SNI extraction.
 */
public final class TlsInterceptor {

    private TlsInterceptor() {
    }

    /** Returns true if the first bytes look like a TLS handshake record (ClientHello). */
    public static boolean looksLikeTls(byte[] data, int offset, int length) {
        if (data == null || length < 5) {
            return false;
        }
        int contentType = data[offset] & 0xFF;
        if (contentType != 22) { // handshake
            return false;
        }
        int version = ((data[offset + 1] & 0xFF) << 8) | (data[offset + 2] & 0xFF);
        return version >= 0x0300 && version <= 0x0303;
    }

    public static boolean looksLikeTls(ByteBuf buf) {
        if (buf == null || buf.readableBytes() < 5) {
            return false;
        }
        int idx = buf.readerIndex();
        int contentType = buf.getUnsignedByte(idx);
        if (contentType != 22) {
            return false;
        }
        int version = buf.getUnsignedShort(idx + 1);
        return version >= 0x0300 && version <= 0x0303;
    }

    /**
     * Extracts the SNI hostname from a TLS ClientHello record.
     *
     * @return validated hostname, or {@code null} if absent/malformed
     */
    public static String extractSni(ByteBuf buf) {
        if (buf == null) {
            return null;
        }
        byte[] data = new byte[buf.readableBytes()];
        buf.getBytes(buf.readerIndex(), data);
        return extractSni(data, 0, data.length);
    }

    /**
     * Extracts the SNI hostname from a TLS ClientHello record with bounds checking throughout.
     *
     * @return validated hostname, or {@code null} if absent/malformed
     */
    public static String extractSni(byte[] data, int offset, int length) {
        if (data == null || length < 44) {
            return null;
        }
        try {
            int end = offset + length;
            int pos = offset;
            if (data[pos] != 22) { // handshake
                return null;
            }
            int recordLen = ((data[pos + 3] & 0xFF) << 8) | (data[pos + 4] & 0xFF);
            int recordEnd = Math.min(end, pos + 5 + recordLen);
            pos += 5;

            if (pos + 4 > recordEnd || data[pos] != 1) { // ClientHello
                return null;
            }
            int hsLen = ((data[pos + 1] & 0xFF) << 16)
                    | ((data[pos + 2] & 0xFF) << 8)
                    | (data[pos + 3] & 0xFF);
            int hsEnd = Math.min(recordEnd, pos + 4 + hsLen);
            pos += 4;

            // client_version(2) + random(32)
            if (pos + 34 > hsEnd) {
                return null;
            }
            pos += 34;

            if (pos + 1 > hsEnd) {
                return null;
            }
            int sessionIdLen = data[pos] & 0xFF;
            pos += 1 + sessionIdLen;
            if (pos > hsEnd) {
                return null;
            }

            if (pos + 2 > hsEnd) {
                return null;
            }
            int cipherLen = ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
            pos += 2 + cipherLen;
            if (pos > hsEnd) {
                return null;
            }

            if (pos + 1 > hsEnd) {
                return null;
            }
            int compLen = data[pos] & 0xFF;
            pos += 1 + compLen;
            if (pos > hsEnd) {
                return null;
            }

            if (pos + 2 > hsEnd) {
                return null;
            }
            int extTotalLen = ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
            pos += 2;
            int extEnd = Math.min(hsEnd, pos + extTotalLen);

            while (pos + 4 <= extEnd) {
                int extType = ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
                int extLen = ((data[pos + 2] & 0xFF) << 8) | (data[pos + 3] & 0xFF);
                pos += 4;
                if (pos + extLen > extEnd) {
                    return null;
                }
                if (extType == 0x0000) { // server_name
                    if (extLen < 5) {
                        return null;
                    }
                    int listLen = ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
                    int p = pos + 2;
                    int listEnd = Math.min(pos + extLen, p + listLen);
                    while (p + 3 <= listEnd) {
                        int nameType = data[p] & 0xFF;
                        int nameLen = ((data[p + 1] & 0xFF) << 8) | (data[p + 2] & 0xFF);
                        p += 3;
                        if (p + nameLen > listEnd) {
                            return null;
                        }
                        if (nameType == 0) {
                            String host = new String(data, p, nameLen, StandardCharsets.US_ASCII);
                            return isValidHostname(host)
                                    ? host.toLowerCase(Locale.ROOT) : null;
                        }
                        p += nameLen;
                    }
                    return null;
                }
                pos += extLen;
            }
        } catch (RuntimeException e) {
            return null;
        }
        return null;
    }

    /**
     * Extracts ALPN protocol names from a TLS ClientHello (extension 0x0010).
     *
     * @return offered protocol names in client order, or an empty list if absent/malformed
     */
    public static List<String> extractAlpn(byte[] data, int offset, int length) {
        if (data == null || length < 44) {
            return Collections.emptyList();
        }
        try {
            int end = offset + length;
            int pos = offset;
            if (data[pos] != 22) {
                return Collections.emptyList();
            }
            int recordLen = ((data[pos + 3] & 0xFF) << 8) | (data[pos + 4] & 0xFF);
            int recordEnd = Math.min(end, pos + 5 + recordLen);
            pos += 5;
            if (pos + 4 > recordEnd || data[pos] != 1) {
                return Collections.emptyList();
            }
            int hsLen = ((data[pos + 1] & 0xFF) << 16)
                    | ((data[pos + 2] & 0xFF) << 8)
                    | (data[pos + 3] & 0xFF);
            int hsEnd = Math.min(recordEnd, pos + 4 + hsLen);
            pos += 4;
            if (pos + 34 > hsEnd) {
                return Collections.emptyList();
            }
            pos += 34;
            if (pos + 1 > hsEnd) {
                return Collections.emptyList();
            }
            int sessionIdLen = data[pos] & 0xFF;
            pos += 1 + sessionIdLen;
            if (pos + 2 > hsEnd) {
                return Collections.emptyList();
            }
            int cipherLen = ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
            pos += 2 + cipherLen;
            if (pos + 1 > hsEnd) {
                return Collections.emptyList();
            }
            int compLen = data[pos] & 0xFF;
            pos += 1 + compLen;
            if (pos + 2 > hsEnd) {
                return Collections.emptyList();
            }
            int extTotalLen = ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
            pos += 2;
            int extEnd = Math.min(hsEnd, pos + extTotalLen);
            while (pos + 4 <= extEnd) {
                int extType = ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
                int extLen = ((data[pos + 2] & 0xFF) << 8) | (data[pos + 3] & 0xFF);
                pos += 4;
                if (pos + extLen > extEnd) {
                    return Collections.emptyList();
                }
                if (extType == 0x0010) {
                    if (extLen < 2) {
                        return Collections.emptyList();
                    }
                    int listLen = ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
                    int p = pos + 2;
                    int listEnd = Math.min(pos + extLen, p + listLen);
                    List<String> protocols = new ArrayList<>();
                    while (p < listEnd) {
                        int nameLen = data[p] & 0xFF;
                        p++;
                        if (nameLen == 0 || p + nameLen > listEnd) {
                            break;
                        }
                        protocols.add(new String(data, p, nameLen, StandardCharsets.US_ASCII));
                        p += nameLen;
                    }
                    return protocols;
                }
                pos += extLen;
            }
        } catch (RuntimeException e) {
            return Collections.emptyList();
        }
        return Collections.emptyList();
    }

    /** Validates a hostname suitable for certificate minting / SNI use. */
    public static boolean isValidHostname(String host) {
        if (host == null || host.isEmpty() || host.length() > 253) {
            return false;
        }
        if (host.startsWith(".") || host.endsWith(".") || host.contains("..")) {
            return false;
        }
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
            if (!ok) {
                return false;
            }
        }
        return true;
    }
}
