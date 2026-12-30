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
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import org.ietf.jgss.GSSContext;
import org.ietf.jgss.GSSException;
import org.ietf.jgss.GSSManager;
import org.ietf.jgss.GSSName;
import org.ietf.jgss.Oid;

/**
 * HTTP proxy authentication state machine for Basic, NTLMv2 and SPNEGO/Negotiate (Kerberos SSO).
 * One instance is used per upstream proxy connection; challenges can be multi-round over the same
 * TCP connection.
 */
public final class ProxyAuth {

    public enum Mode {
        NONE,
        BASIC,
        NTLM,
        NEGOTIATE
    }

    public static final class AuthException extends Exception {
        public AuthException(String message) {
            super(message);
        }

        public AuthException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    private ProxyAuth() {
    }

    public static Mode parseMode(String value) {
        if (value == null) {
            return Mode.BASIC;
        }
        switch (value.trim().toUpperCase(Locale.ROOT)) {
            case "NONE":
                return Mode.NONE;
            case "NTLM":
                return Mode.NTLM;
            case "NEGOTIATE":
                return Mode.NEGOTIATE;
            case "BASIC":
            default:
                return Mode.BASIC;
        }
    }

    public static Session createSession(String modeValue, String username, String password,
            String proxyHost) {
        return new Session(parseMode(modeValue), username, password, proxyHost);
    }

    /** Per-connection authentication session. */
    public static final class Session {
        private final Mode mode;
        private final String username;
        private final String password;
        private final String proxyHost;
        private boolean initialSent;
        private boolean type1Sent;
        private boolean type2Seen;
        private boolean type3Sent;
        private GSSContext gssContext;

        Session(Mode mode, String username, String password, String proxyHost) {
            this.mode = mode;
            this.username = username == null ? "" : username;
            this.password = password == null ? "" : password;
            this.proxyHost = proxyHost == null ? "" : proxyHost;
        }

        public Mode getMode() {
            return mode;
        }

        /** Returns the Proxy-Authorization value for the first request, or null. */
        public String initialAuthorization() throws AuthException {
            switch (mode) {
                case NONE:
                    return null;
                case BASIC:
                    if (username.isEmpty() && password.isEmpty()) {
                        return null;
                    }
                    initialSent = true;
                    return basicHeader();
                case NTLM:
                    initialSent = true;
                    type1Sent = true;
                    return "NTLM " + Ntlm.createType1();
                case NEGOTIATE: {
                    try {
                        String token = startGss();
                        initialSent = token != null;
                        return token != null ? "Negotiate " + token : null;
                    } catch (GSSException e) {
                        throw new AuthException("Negotiate/Kerberos unavailable: "
                                + e.getMessage(), e);
                    }
                }
                default:
                    return null;
            }
        }

        /** Returns the next Proxy-Authorization value after a 407 challenge, or throws. */
        public String respondToChallenge(List<String> proxyAuthenticateHeaders)
                throws AuthException {
            if (proxyAuthenticateHeaders == null || proxyAuthenticateHeaders.isEmpty()) {
                throw new AuthException("Proxy returned 407 without Proxy-Authenticate header");
            }
            switch (mode) {
                case NONE:
                    throw new AuthException("Proxy authentication required (407)");
                case BASIC: {
                    String challenge = findChallenge(proxyAuthenticateHeaders, "Basic");
                    if (challenge == null) {
                        throw new AuthException("Proxy does not offer Basic authentication");
                    }
                    if (initialSent) {
                        throw new AuthException("Proxy rejected Basic credentials (407)");
                    }
                    initialSent = true;
                    return basicHeader();
                }
                case NTLM: {
                    String token = findChallenge(proxyAuthenticateHeaders, "NTLM");
                    if (token == null) {
                        throw new AuthException("Proxy does not offer NTLM authentication");
                    }
                    if (token.isEmpty()) {
                        if (!type1Sent) {
                            type1Sent = true;
                            return "NTLM " + Ntlm.createType1();
                        }
                        throw new AuthException("NTLM proxy rejected Type 1 message");
                    }
                    if (type2Seen) {
                        throw new AuthException("NTLM proxy rejected credentials (407)");
                    }
                    type2Seen = true;
                    String type3;
                    try {
                        type3 = Ntlm.createType3(token, username, password);
                    } catch (RuntimeException e) {
                        throw new AuthException(e.getMessage(), e);
                    }
                    type3Sent = true;
                    return "NTLM " + type3;
                }
                case NEGOTIATE: {
                    String challenge = findChallenge(proxyAuthenticateHeaders, "Negotiate");
                    if (challenge == null) {
                        throw new AuthException("Proxy does not offer Negotiate authentication");
                    }
                    if (gssContext == null) {
                        try {
                            String token = startGss();
                            if (token == null) {
                                throw new AuthException("Could not create Negotiate token");
                            }
                            initialSent = true;
                            return "Negotiate " + token;
                        } catch (GSSException e) {
                            throw new AuthException("Negotiate/Kerberos unavailable: "
                                    + e.getMessage(), e);
                        }
                    }
                    if (challenge.isEmpty()) {
                        throw new AuthException("Proxy returned empty Negotiate challenge");
                    }
                    try {
                        byte[] token = Base64.getDecoder().decode(challenge);
                        byte[] next = gssContext.initSecContext(token, 0, token.length);
                        if (next != null && next.length > 0) {
                            return "Negotiate " + Base64.getEncoder().encodeToString(next);
                        }
                        throw new AuthException("Negotiate authentication rejected or incomplete");
                    } catch (IllegalArgumentException | GSSException e) {
                        throw new AuthException("Negotiate authentication failed: "
                                + e.getMessage(), e);
                    }
                }
                default:
                    throw new AuthException("Unsupported proxy authentication mode");
            }
        }

        private String basicHeader() {
            String creds = username + ":" + password;
            return "Basic " + Base64.getEncoder().encodeToString(
                    creds.getBytes(StandardCharsets.UTF_8));
        }

        private String startGss() throws GSSException {
            GSSManager manager = GSSManager.getInstance();
            GSSName server = manager.createName("HTTP@" + proxyHost,
                    GSSName.NT_HOSTBASED_SERVICE);
            gssContext = manager.createContext(server, new Oid("1.3.6.1.5.5.2"),
                    null, GSSContext.DEFAULT_LIFETIME);
            gssContext.requestCredDeleg(false);
            byte[] token = gssContext.initSecContext(new byte[0], 0, 0);
            return token != null && token.length > 0
                    ? Base64.getEncoder().encodeToString(token) : null;
        }

        private static String findChallenge(List<String> headers, String scheme) {
            for (String header : headers) {
                if (header == null) {
                    continue;
                }
                String trimmed = header.trim();
                if (trimmed.regionMatches(true, 0, scheme, 0, scheme.length())) {
                    if (trimmed.length() == scheme.length()) {
                        return "";
                    }
                    if (Character.isWhitespace(trimmed.charAt(scheme.length()))) {
                        return trimmed.substring(scheme.length()).trim();
                    }
                }
            }
            return null;
        }
    }
}
