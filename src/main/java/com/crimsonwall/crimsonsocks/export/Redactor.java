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
package com.crimsonwall.crimsonsocks.export;

import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** Optional redaction of sensitive headers/values in HAR exports and audit logs. */
public final class Redactor {

    private static final Set<String> SENSITIVE_HEADERS = Set.of(
            "authorization", "proxy-authorization", "cookie", "set-cookie",
            "x-api-key", "api-key", "x-auth-token", "x-access-token",
            "x-csrf-token", "x-xsrf-token", "www-authenticate", "proxy-authenticate");

    // Query parameter names that usually hold a secret.
    private static final Pattern SENSITIVE_QUERY = Pattern.compile(
            "(?i)([?&#][^=&#]*(?:token|key|secret|passw|pwd|session|auth|sig|code)[^=&#]*=)[^&#]*");

    private Redactor() {
    }

    /** Hides secret query values, then applies the user patterns. */
    public static String redactUrl(String url, String extraPatterns) {
        if (url == null) {
            return "";
        }
        return redactValue(SENSITIVE_QUERY.matcher(url).replaceAll("$1[REDACTED]"), extraPatterns);
    }

    public static boolean isSensitiveHeader(String name, String value, String extraPatterns) {
        if (name != null && SENSITIVE_HEADERS.contains(name.trim().toLowerCase(Locale.ROOT))) {
            return true;
        }
        if (extraPatterns != null && !extraPatterns.trim().isEmpty()) {
            for (String p : extraPatterns.split("\\r?\\n")) {
                String trimmed = p.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                try {
                    Pattern pattern = Pattern.compile(trimmed);
                    if ((name != null && pattern.matcher(name).find())
                            || (value != null && pattern.matcher(value).find())) {
                        return true;
                    }
                } catch (RuntimeException ignored) {
                    // invalid pattern ignored
                }
            }
        }
        return false;
    }

    public static String redactValue(String value, String extraPatterns) {
        if (value == null) {
            return "";
        }
        if (extraPatterns == null || extraPatterns.trim().isEmpty()) {
            return value;
        }
        String result = value;
        for (String p : extraPatterns.split("\\r?\\n")) {
            String trimmed = p.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            try {
                result = Pattern.compile(trimmed).matcher(result).replaceAll("[REDACTED]");
            } catch (RuntimeException ignored) {
                // invalid pattern ignored
            }
        }
        return result;
    }
}
