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

import java.io.File;
import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import org.apache.commons.configuration.ConfigurationException;
import org.apache.commons.configuration.HierarchicalConfiguration;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/**
 * Loads and saves host routing rules using ZAP's XML configuration facilities.
 *
 * <p>Rules are persisted in {@code <zapHome>/crimsonsocks/host-rules.xml} using an atomic
 * write-to-temp-and-move operation.
 */
public class HostRuleStorage {

    private static final Logger LOGGER = LogManager.getLogger(HostRuleStorage.class);
    private static final String CONFIG_DIR = "crimsonsocks";
    private static final String CONFIG_FILE = "host-rules.xml";
    private static final String ROOT_KEY = "host-rules";
    private static final String RULE_KEY = "rule";
    private static final String CONFIG_VERSION = "2";

    private final File configFile;

    /** Constructs storage whose config file lives in the ZAP home directory. */
    public HostRuleStorage() {
        File dir = new File(Constant.getZapHome(), CONFIG_DIR);
        this.configFile = new File(dir, CONFIG_FILE);
    }

    /**
     * Loads all saved host rules from disk, skipping invalid patterns with a warning.
     *
     * @return list of valid rules, empty if none exist
     */
    public List<HostRule> load() {
        List<HostRule> rules = new ArrayList<>();
        if (!configFile.exists()) {
            return rules;
        }

        try {
            ZapXmlConfiguration config = new ZapXmlConfiguration(configFile);
            List<HierarchicalConfiguration> nodes = config.configurationsAt(RULE_KEY);
            for (HierarchicalConfiguration node : nodes) {
                String name = node.getString("[@name]", "");
                String pattern = node.getString("[@pattern]", "");
                boolean enabled = node.getBoolean("[@enabled]", true);
                boolean inspect = node.getBoolean("[@inspect]", true);
                String tlsMode = node.getString("[@tlsMode]", HostRule.TLS_DEFAULT);
                String route = node.getString("[@route]", "");
                HostRule rule = new HostRule(name, pattern, enabled, inspect, tlsMode, route);
                if (rule.isValidPattern()) {
                    rules.add(rule);
                } else {
                    LOGGER.warn("Skipping host rule '{}' with invalid regex: {}", name, pattern);
                }
            }
        } catch (ConfigurationException e) {
            LOGGER.warn("Failed to load host rules from {}", configFile.getAbsolutePath(), e);
        }
        return rules;
    }

    /**
     * Returns the first-run default rule set: inspect loopback destinations only.
     *
     * <p>Everything else falls through to the global inspection mode.
     */
    public static List<HostRule> createDefaults() {
        List<HostRule> defaults = new ArrayList<>();
        defaults.add(new HostRule(
                "Localhost",
                "localhost|127\\.0\\.0\\.1|0:0:0:0:0:0:0:1|::1",
                true,
                true));
        return defaults;
    }

    /**
     * Saves the given host rules atomically (temp file + atomic move with fallback).
     *
     * @param rules the rules to persist
     */
    public void save(List<HostRule> rules) {
        Path target = configFile.toPath();
        Path parent = target.getParent();
        Path temp = parent == null ? null : parent.resolve(CONFIG_FILE + ".tmp");
        try {
            if (parent != null) {
                Files.createDirectories(parent);
            }
            ZapXmlConfiguration config = new ZapXmlConfiguration();
            config.setRootElementName(ROOT_KEY);
            config.setProperty("[@version]", CONFIG_VERSION);

            for (int i = 0; i < rules.size(); i++) {
                HostRule rule = rules.get(i);
                String key = RULE_KEY + "(" + i + ")";
                config.setProperty(key + "[@name]", rule.getName());
                config.setProperty(key + "[@pattern]", rule.getPattern());
                config.setProperty(key + "[@enabled]", rule.isEnabled());
                config.setProperty(key + "[@inspect]", rule.isInspect());
                config.setProperty(key + "[@tlsMode]", rule.getTlsMode());
                config.setProperty(key + "[@route]", rule.getRoute());
            }

            config.save(temp.toFile());
            try {
                Files.move(temp, target,
                        StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (ConfigurationException | IOException e) {
            LOGGER.error("Failed to save host rules to {}", configFile.getAbsolutePath(), e);
            if (temp != null) {
                try {
                    Files.deleteIfExists(temp);
                } catch (IOException ignored) {
                    // best effort cleanup
                }
            }
        }
    }
}
