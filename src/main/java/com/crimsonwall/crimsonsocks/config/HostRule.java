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

import java.util.regex.Pattern;

/**
 * A host routing rule controlling which destination hosts are inspected vs. passed through by the
 * SOCKS5 proxy.
 *
 * <p>Patterns are Java regular expressions matched against the <strong>entire</strong> destination
 * host using {@link java.util.regex.Matcher#matches()}. Use {@code .*} for substring/prefix/suffix
 * matching. Rules are evaluated in list order; the first enabled rule that matches wins.
 */
public class HostRule {

    public static final String TLS_DEFAULT = "DEFAULT";
    public static final String TLS_MITM = "MITM";
    public static final String TLS_NO_MITM = "NO_MITM";

    private volatile String name;
    private volatile String pattern;
    private volatile boolean enabled;
    private volatile boolean inspect;
    private volatile String tlsMode = TLS_DEFAULT;
    private volatile String route = "";
    private volatile transient Pattern compiledPattern;

    /** Creates an empty, disabled rule. */
    public HostRule() {
        this("", "", false, true);
    }

    public HostRule(String name, String pattern, boolean enabled, boolean inspect) {
        this(name, pattern, enabled, inspect, TLS_DEFAULT, "");
    }

    public HostRule(String name, String pattern, boolean enabled, boolean inspect,
            String tlsMode, String route) {
        this.name = name == null ? "" : name;
        this.pattern = pattern == null ? "" : pattern;
        this.enabled = enabled;
        this.inspect = inspect;
        setTlsMode(tlsMode);
        this.route = route == null ? "" : route.trim();
    }

    /** Creates a deep copy of another rule. */
    public HostRule(HostRule other) {
        this.name = other.name;
        this.pattern = other.pattern;
        this.enabled = other.enabled;
        this.inspect = other.inspect;
        this.tlsMode = other.tlsMode;
        this.route = other.route;
        this.compiledPattern = other.compiledPattern;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name == null ? "" : name;
    }

    public String getPattern() {
        return pattern;
    }

    public void setPattern(String pattern) {
        synchronized (this) {
            this.pattern = pattern == null ? "" : pattern;
            this.compiledPattern = null;
        }
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public boolean isInspect() {
        return inspect;
    }

    public void setInspect(boolean inspect) {
        this.inspect = inspect;
    }

    public String getTlsMode() {
        return tlsMode;
    }

    public void setTlsMode(String tlsMode) {
        if (TLS_MITM.equals(tlsMode) || TLS_NO_MITM.equals(tlsMode)) {
            this.tlsMode = tlsMode;
        } else {
            this.tlsMode = TLS_DEFAULT;
        }
    }

    public String getRoute() {
        return route;
    }

    public void setRoute(String route) {
        this.route = route == null ? "" : route.trim();
    }

    /**
     * Returns a compiled {@link Pattern}, or {@code null} if the pattern string is empty or invalid.
     */
    public Pattern getCompiledPattern() {
        Pattern p = compiledPattern;
        if (p != null) {
            return p;
        }
        String currentPattern = pattern;
        if (currentPattern == null || currentPattern.isEmpty()) {
            return null;
        }
        synchronized (this) {
            if (compiledPattern != null) {
                return compiledPattern;
            }
            if (!currentPattern.equals(pattern)) {
                currentPattern = pattern;
            }
            try {
                // Host names do not depend on letter case.
                compiledPattern = Pattern.compile(currentPattern, Pattern.CASE_INSENSITIVE);
                return compiledPattern;
            } catch (RuntimeException e) {
                return null;
            }
        }
    }

    /** Returns whether this rule's pattern is a valid regex (empty patterns are invalid). */
    public boolean isValidPattern() {
        return pattern != null && !pattern.isEmpty() && getCompiledPattern() != null;
    }

    /** Returns whether the given destination host matches this rule (full-string match). */
    public boolean matches(String host) {
        if (host == null) {
            return false;
        }
        Pattern p = getCompiledPattern();
        return p != null && p.matcher(host).matches();
    }

    public HostRule copy() {
        return new HostRule(this);
    }
}
