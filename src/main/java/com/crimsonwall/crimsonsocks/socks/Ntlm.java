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
package com.crimsonwall.crimsonsocks.socks;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Minimal NTLMv2 client implementation for HTTP proxy CONNECT authentication. */
final class Ntlm {

    private static final int TYPE1_FLAGS = 0x00000001 | 0x00000200 | 0x00008000
            | 0x00080000 | 0x20000000 | 0x80000000;
    private static final SecureRandom RANDOM = new SecureRandom();

    private Ntlm() {
    }

    static String createType1() {
        byte[] msg = new byte[32];
        System.arraycopy("NTLMSSP\0".getBytes(StandardCharsets.US_ASCII), 0, msg, 0, 8);
        intToLe(msg, 8, 1);
        intToLe(msg, 12, TYPE1_FLAGS);
        // domain/workstation security buffers are zeroed
        return Base64.getEncoder().encodeToString(msg);
    }

    static String createType3(String type2Base64, String username, String password) {
        byte[] type2;
        try {
            type2 = Base64.getDecoder().decode(type2Base64.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Malformed NTLM Type 2 challenge");
        }
        if (type2.length < 48 || !startsWithSignature(type2) || getIntLe(type2, 8) != 2) {
            throw new IllegalArgumentException("Invalid NTLM Type 2 challenge");
        }
        int flags = getIntLe(type2, 20);
        byte[] serverChallenge = new byte[8];
        System.arraycopy(type2, 24, serverChallenge, 0, 8);
        int targetInfoLen = getShortLe(type2, 40);
        int targetInfoOffset = getIntLe(type2, 44);
        byte[] targetInfo = new byte[0];
        if (targetInfoLen > 0 && targetInfoOffset >= 0
                && targetInfoOffset + targetInfoLen <= type2.length) {
            targetInfo = new byte[targetInfoLen];
            System.arraycopy(type2, targetInfoOffset, targetInfo, 0, targetInfoLen);
        }

        String user = username == null ? "" : username;
        String domain = "";
        int slash = user.indexOf('\\');
        if (slash >= 0) {
            domain = user.substring(0, slash);
            user = user.substring(slash + 1);
        } else if (user.indexOf('@') > 0) {
            // UPN: use empty domain for NTLMv2 calculation
            user = user.substring(0, user.indexOf('@'));
        }
        byte[] domainBytes = domain.getBytes(StandardCharsets.UTF_16LE);
        byte[] userBytes = user.getBytes(StandardCharsets.UTF_16LE);
        byte[] workstation = "CRIMSONSOCKS".getBytes(StandardCharsets.UTF_16LE);

        byte[] passwordBytes = (password == null ? "" : password)
                .getBytes(StandardCharsets.UTF_16LE);
        byte[] ntHash = md4(passwordBytes);
        byte[] responseKeyInput = (user.toUpperCase(Locale.ROOT) + domain)
                .getBytes(StandardCharsets.UTF_16LE);
        byte[] responseKey = hmacMd5(ntHash, responseKeyInput);

        byte[] clientChallenge = new byte[8];
        RANDOM.nextBytes(clientChallenge);
        long fileTime = (System.currentTimeMillis() + 11644473600000L) * 10000L;
        byte[] timestamp = new byte[8];
        for (int i = 0; i < 8; i++) {
            timestamp[i] = (byte) (fileTime >>> (8 * i));
        }

        byte[] blob = new byte[28 + targetInfo.length + 4];
        blob[0] = 1;
        blob[1] = 1;
        System.arraycopy(timestamp, 0, blob, 8, 8);
        System.arraycopy(clientChallenge, 0, blob, 16, 8);
        System.arraycopy(targetInfo, 0, blob, 28, targetInfo.length);
        // trailing four zero bytes already zeroed

        byte[] challengeAndBlob = concat(serverChallenge, blob);
        byte[] ntProof = hmacMd5(responseKey, challengeAndBlob);
        byte[] ntResponse = concat(ntProof, blob);
        byte[] lmProof = hmacMd5(responseKey, concat(serverChallenge, clientChallenge));
        byte[] lmResponse = concat(lmProof, clientChallenge);
        byte[] sessionKey = new byte[0];

        int payloadOffset = 64;
        int lmOffset = payloadOffset;
        int ntOffset = lmOffset + lmResponse.length;
        int domainOffset = ntOffset + ntResponse.length;
        int userOffset = domainOffset + domainBytes.length;
        int workstationOffset = userOffset + userBytes.length;
        int sessionKeyOffset = workstationOffset + workstation.length;
        byte[] total = new byte[sessionKeyOffset + sessionKey.length];
        System.arraycopy("NTLMSSP\0".getBytes(StandardCharsets.US_ASCII), 0, total, 0, 8);
        intToLe(total, 8, 3);
        putSecurityBuffer(total, 12, lmResponse.length, lmOffset);
        putSecurityBuffer(total, 20, ntResponse.length, ntOffset);
        putSecurityBuffer(total, 28, domainBytes.length, domainOffset);
        putSecurityBuffer(total, 36, userBytes.length, userOffset);
        putSecurityBuffer(total, 44, workstation.length, workstationOffset);
        putSecurityBuffer(total, 52, sessionKey.length, sessionKeyOffset);
        intToLe(total, 60, flags & 0xE28A8235 | 0x00000001 | 0x00000200 | 0x00008000);
        System.arraycopy(lmResponse, 0, total, lmOffset, lmResponse.length);
        System.arraycopy(ntResponse, 0, total, ntOffset, ntResponse.length);
        System.arraycopy(domainBytes, 0, total, domainOffset, domainBytes.length);
        System.arraycopy(userBytes, 0, total, userOffset, userBytes.length);
        System.arraycopy(workstation, 0, total, workstationOffset, workstation.length);
        return Base64.getEncoder().encodeToString(total);
    }

    private static boolean startsWithSignature(byte[] data) {
        byte[] sig = "NTLMSSP\0".getBytes(StandardCharsets.US_ASCII);
        for (int i = 0; i < 8; i++) {
            if (data[i] != sig[i]) {
                return false;
            }
        }
        return true;
    }

    private static void putSecurityBuffer(byte[] target, int offset, int length, int dataOffset) {
        target[offset] = (byte) (length & 0xFF);
        target[offset + 1] = (byte) ((length >> 8) & 0xFF);
        target[offset + 2] = (byte) (length & 0xFF);
        target[offset + 3] = (byte) ((length >> 8) & 0xFF);
        intToLe(target, offset + 4, dataOffset);
    }

    private static int getShortLe(byte[] data, int offset) {
        return (data[offset] & 0xFF) | ((data[offset + 1] & 0xFF) << 8);
    }

    private static int getIntLe(byte[] data, int offset) {
        return (data[offset] & 0xFF)
                | ((data[offset + 1] & 0xFF) << 8)
                | ((data[offset + 2] & 0xFF) << 16)
                | ((data[offset + 3] & 0xFF) << 24);
    }

    private static void intToLe(byte[] target, int offset, int value) {
        target[offset] = (byte) (value & 0xFF);
        target[offset + 1] = (byte) ((value >>> 8) & 0xFF);
        target[offset + 2] = (byte) ((value >>> 16) & 0xFF);
        target[offset + 3] = (byte) ((value >>> 24) & 0xFF);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    private static byte[] hmacMd5(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacMD5");
            mac.init(new SecretKeySpec(key, "HmacMD5"));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new IllegalStateException("HMAC-MD5 unavailable", e);
        }
    }

    private static byte[] md4(byte[] input) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD4");
            return md.digest(input);
        } catch (Exception ignored) {
            return md4Pure(input);
        }
    }

    /** Pure-Java MD4 fallback (JDK providers do not always expose MD4). */
    private static byte[] md4Pure(byte[] input) {
        int msgLen = input.length;
        int paddedLen = ((msgLen + 8) / 64 + 1) * 64;
        byte[] msg = new byte[paddedLen];
        System.arraycopy(input, 0, msg, 0, msgLen);
        msg[msgLen] = (byte) 0x80;
        long bitLen = (long) msgLen * 8L;
        for (int i = 0; i < 8; i++) {
            msg[paddedLen - 8 + i] = (byte) (bitLen >>> (8 * i));
        }
        int a0 = 0x67452301;
        int b0 = 0xEFCDAB89;
        int c0 = 0x98BADCFE;
        int d0 = 0x10325476;
        int[] x = new int[16];
        for (int block = 0; block < paddedLen; block += 64) {
            for (int i = 0; i < 16; i++) {
                int off = block + i * 4;
                x[i] = (msg[off] & 0xFF) | ((msg[off + 1] & 0xFF) << 8)
                        | ((msg[off + 2] & 0xFF) << 16) | ((msg[off + 3] & 0xFF) << 24);
            }
            int a = a0;
            int b = b0;
            int c = c0;
            int d = d0;
            int[] s1 = {3, 7, 11, 19};
            for (int i = 0; i < 16; i++) {
                int f = (b & c) | (~b & d);
                int k = i;
                a = Integer.rotateLeft(a + f + x[k], s1[i % 4]);
                int tmp = a; a = d; d = c; c = b; b = tmp;
            }
            int[] order2 = {0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15};
            int[] s2 = {3, 5, 9, 13};
            for (int i = 0; i < 16; i++) {
                int f = (b & c) | (b & d) | (c & d);
                int k = order2[i];
                a = Integer.rotateLeft(a + f + x[k] + 0x5A827999, s2[i % 4]);
                int tmp = a; a = d; d = c; c = b; b = tmp;
            }
            int[] order3 = {0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15};
            int[] s3 = {3, 9, 11, 15};
            for (int i = 0; i < 16; i++) {
                int f = b ^ c ^ d;
                int k = order3[i];
                a = Integer.rotateLeft(a + f + x[k] + 0x6ED9EBA1, s3[i % 4]);
                int tmp = a; a = d; d = c; c = b; b = tmp;
            }
            a0 += a;
            b0 += b;
            c0 += c;
            d0 += d;
        }
        byte[] out = new byte[16];
        int[] words = {a0, b0, c0, d0};
        for (int i = 0; i < 4; i++) {
            for (int j = 0; j < 4; j++) {
                out[i * 4 + j] = (byte) (words[i] >>> (8 * j));
            }
        }
        return out;
    }
}
