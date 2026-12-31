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

import com.crimsonwall.crimsonsocks.ExtensionCrimsonSocks;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;

/** Exports/imports CrimsonSocks settings and host rules as a portable JSON profile. */
public final class ConfigProfile {

    private ConfigProfile() {
    }

    public static void exportTo(Path path, CrimsonSocksParam p, List<HostRule> rules)
            throws IOException {
        JSONObject root = new JSONObject();
        root.put("version", 1);
        JSONObject s = new JSONObject();
        s.put("enabled", p.isEnabled());
        s.put("bindAddress", p.getBindAddress());
        s.put("port", p.getPort());
        s.put("authMode", p.getAuthMode());
        s.put("authUsername", p.getAuthUsername());
        s.put("authPassword", CrimsonSocksParam.PasswordObfuscator.obfuscate(
                p.getAuthPassword()));
        s.put("inspectionMode", p.getInspectionMode());
        s.put("tlsInterception", p.isTlsInterception());
        s.put("feedHistory", p.isFeedHistory());
        s.put("maxCaptureBytes", p.getMaxCaptureBytes());
        s.put("maxSessions", p.getMaxSessions());
        s.put("maxTotalCaptureBytes", p.getMaxTotalCaptureBytes());
        s.put("connectTimeoutMs", p.getConnectTimeoutMs());
        s.put("handshakeTimeoutMs", p.getHandshakeTimeoutMs());
        s.put("idleTimeoutMs", p.getIdleTimeoutMs());
        s.put("upstreamMode", p.getUpstreamMode());
        s.put("upstreamHost", p.getUpstreamHost());
        s.put("upstreamPort", p.getUpstreamPort());
        s.put("upstreamUsername", p.getUpstreamUsername());
        s.put("upstreamPassword", CrimsonSocksParam.PasswordObfuscator.obfuscate(
                p.getUpstreamPassword()));
        s.put("upstreamAuthMode", p.getUpstreamAuthMode());
        s.put("upstreamChain", p.getUpstreamChain());
        s.put("upstreamAuthHosts", p.getUpstreamAuthHosts());
        s.put("proxyDiscoveryMode", p.getProxyDiscoveryMode());
        s.put("pacUrl", p.getPacUrl());
        s.put("dnsMode", p.getDnsMode());
        s.put("dnsServers", p.getDnsServers());
        s.put("dnsTimeoutMs", p.getDnsTimeoutMs());
        s.put("dnsStaticHosts", p.getDnsStaticHosts());
        s.put("dnsHappyEyeballs", p.isDnsHappyEyeballs());
        s.put("tlsTrustMode", p.getTlsTrustMode());
        s.put("tlsCaPath", p.getTlsCaPath());
        s.put("tlsClientCertPath", p.getTlsClientCertPath());
        s.put("tlsClientKeyPath", p.getTlsClientKeyPath());
        s.put("tlsClientKeyPassword", CrimsonSocksParam.PasswordObfuscator.obfuscate(
                p.getTlsClientKeyPassword()));
        s.put("upstreamSniOverride", p.getUpstreamSniOverride());
        s.put("tlsAlpnMode", p.getTlsAlpnMode());
        s.put("tlsMinVersion", p.getTlsMinVersion());
        s.put("tlsMaxVersion", p.getTlsMaxVersion());
        s.put("auditEnabled", p.isAuditEnabled());
        s.put("auditPath", p.getAuditPath());
        s.put("redactSensitive", p.isRedactSensitive());
        s.put("redactionPatterns", p.getRedactionPatterns());
        root.put("settings", s);
        JSONArray rulesArray = new JSONArray();
        for (HostRule rule : rules) {
            JSONObject r = new JSONObject();
            r.put("name", rule.getName());
            r.put("pattern", rule.getPattern());
            r.put("enabled", rule.isEnabled());
            r.put("inspect", rule.isInspect());
            r.put("tlsMode", rule.getTlsMode());
            r.put("route", rule.getRoute());
            rulesArray.add(r);
        }
        root.put("hostRules", rulesArray);
        Path parent = path.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.writeString(path, root.toString(2), StandardCharsets.UTF_8);
    }

    public static void importFrom(Path path, ExtensionCrimsonSocks extension) throws Exception {
        String text = Files.readString(path, StandardCharsets.UTF_8);
        JSONObject root = JSONObject.fromObject(text);
        JSONObject s = root.optJSONObject("settings");
        CrimsonSocksParam p = extension.getParam();
        if (s != null) {
            apply(p, s);
        }
        JSONArray rulesArray = root.optJSONArray("hostRules");
        if (rulesArray != null) {
            List<HostRule> rules = new ArrayList<>();
            for (int i = 0; i < rulesArray.size(); i++) {
                JSONObject r = rulesArray.getJSONObject(i);
                HostRule rule = new HostRule(
                        r.optString("name", ""),
                        r.optString("pattern", ""),
                        r.optBoolean("enabled", true),
                        r.optBoolean("inspect", true),
                        r.optString("tlsMode", HostRule.TLS_DEFAULT),
                        r.optString("route", ""));
                if (!rule.isValidPattern()) {
                    throw new IllegalArgumentException("Invalid rule pattern: " + rule.getPattern());
                }
                rules.add(rule);
            }
            extension.setHostRules(rules);
            extension.saveHostRules();
        }
        extension.applySettings();
    }

    private static void apply(CrimsonSocksParam p, JSONObject s) {
        if (s.containsKey("enabled")) p.setEnabled(s.optBoolean("enabled", p.isEnabled()));
        if (s.containsKey("bindAddress")) p.setBindAddress(s.optString("bindAddress", p.getBindAddress()));
        if (s.containsKey("port")) p.setPort(s.optInt("port", p.getPort()));
        if (s.containsKey("authMode")) p.setAuthMode(s.optString("authMode", p.getAuthMode()));
        if (s.containsKey("authUsername")) p.setAuthUsername(s.optString("authUsername", ""));
        if (s.containsKey("authPassword")) p.setAuthPassword(
                CrimsonSocksParam.PasswordObfuscator.deobfuscate(s.optString("authPassword", "")));
        if (s.containsKey("inspectionMode")) p.setInspectionMode(s.optString("inspectionMode", p.getInspectionMode()));
        if (s.containsKey("tlsInterception")) p.setTlsInterception(s.optBoolean("tlsInterception", p.isTlsInterception()));
        if (s.containsKey("feedHistory")) p.setFeedHistory(s.optBoolean("feedHistory", p.isFeedHistory()));
        if (s.containsKey("maxCaptureBytes")) p.setMaxCaptureBytes(s.optInt("maxCaptureBytes", p.getMaxCaptureBytes()));
        if (s.containsKey("maxSessions")) p.setMaxSessions(s.optInt("maxSessions", p.getMaxSessions()));
        if (s.containsKey("maxTotalCaptureBytes")) p.setMaxTotalCaptureBytes(s.optLong("maxTotalCaptureBytes", p.getMaxTotalCaptureBytes()));
        if (s.containsKey("connectTimeoutMs")) p.setConnectTimeoutMs(s.optInt("connectTimeoutMs", p.getConnectTimeoutMs()));
        if (s.containsKey("handshakeTimeoutMs")) p.setHandshakeTimeoutMs(s.optInt("handshakeTimeoutMs", p.getHandshakeTimeoutMs()));
        if (s.containsKey("idleTimeoutMs")) p.setIdleTimeoutMs(s.optInt("idleTimeoutMs", p.getIdleTimeoutMs()));
        if (s.containsKey("upstreamMode")) p.setUpstreamMode(s.optString("upstreamMode", p.getUpstreamMode()));
        if (s.containsKey("upstreamHost")) p.setUpstreamHost(s.optString("upstreamHost", ""));
        if (s.containsKey("upstreamPort")) p.setUpstreamPort(s.optInt("upstreamPort", p.getUpstreamPort()));
        if (s.containsKey("upstreamUsername")) p.setUpstreamUsername(s.optString("upstreamUsername", ""));
        if (s.containsKey("upstreamPassword")) p.setUpstreamPassword(
                CrimsonSocksParam.PasswordObfuscator.deobfuscate(s.optString("upstreamPassword", "")));
        if (s.containsKey("upstreamAuthMode")) p.setUpstreamAuthMode(s.optString("upstreamAuthMode", p.getUpstreamAuthMode()));
        if (s.containsKey("upstreamChain")) p.setUpstreamChain(s.optString("upstreamChain", ""));
        if (s.containsKey("upstreamAuthHosts")) p.setUpstreamAuthHosts(s.optString("upstreamAuthHosts", ""));
        if (s.containsKey("proxyDiscoveryMode")) p.setProxyDiscoveryMode(s.optString("proxyDiscoveryMode", p.getProxyDiscoveryMode()));
        if (s.containsKey("pacUrl")) p.setPacUrl(s.optString("pacUrl", ""));
        if (s.containsKey("dnsMode")) p.setDnsMode(s.optString("dnsMode", p.getDnsMode()));
        if (s.containsKey("dnsServers")) p.setDnsServers(s.optString("dnsServers", ""));
        if (s.containsKey("dnsTimeoutMs")) p.setDnsTimeoutMs(s.optInt("dnsTimeoutMs", p.getDnsTimeoutMs()));
        if (s.containsKey("dnsStaticHosts")) p.setDnsStaticHosts(s.optString("dnsStaticHosts", ""));
        if (s.containsKey("dnsHappyEyeballs")) p.setDnsHappyEyeballs(s.optBoolean("dnsHappyEyeballs", true));
        if (s.containsKey("tlsTrustMode")) p.setTlsTrustMode(s.optString("tlsTrustMode", p.getTlsTrustMode()));
        if (s.containsKey("tlsCaPath")) p.setTlsCaPath(s.optString("tlsCaPath", ""));
        if (s.containsKey("tlsClientCertPath")) p.setTlsClientCertPath(s.optString("tlsClientCertPath", ""));
        if (s.containsKey("tlsClientKeyPath")) p.setTlsClientKeyPath(s.optString("tlsClientKeyPath", ""));
        if (s.containsKey("tlsClientKeyPassword")) p.setTlsClientKeyPassword(
                CrimsonSocksParam.PasswordObfuscator.deobfuscate(s.optString("tlsClientKeyPassword", "")));
        if (s.containsKey("upstreamSniOverride")) p.setUpstreamSniOverride(s.optString("upstreamSniOverride", ""));
        if (s.containsKey("tlsAlpnMode")) p.setTlsAlpnMode(s.optString("tlsAlpnMode", p.getTlsAlpnMode()));
        if (s.containsKey("tlsMinVersion")) p.setTlsMinVersion(s.optString("tlsMinVersion", p.getTlsMinVersion()));
        if (s.containsKey("tlsMaxVersion")) p.setTlsMaxVersion(s.optString("tlsMaxVersion", p.getTlsMaxVersion()));
        if (s.containsKey("auditEnabled")) p.setAuditEnabled(s.optBoolean("auditEnabled", false));
        if (s.containsKey("auditPath")) p.setAuditPath(s.optString("auditPath", ""));
        if (s.containsKey("redactSensitive")) p.setRedactSensitive(s.optBoolean("redactSensitive", false));
        if (s.containsKey("redactionPatterns")) p.setRedactionPatterns(s.optString("redactionPatterns", ""));
    }
}
