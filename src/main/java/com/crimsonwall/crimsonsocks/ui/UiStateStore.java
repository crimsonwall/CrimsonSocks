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

import java.io.File;
import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.LinkedHashMap;
import java.util.Map;
import org.apache.commons.configuration.ConfigurationException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/**
 * Small persistent store for UI preferences (split position, column layout, filters, last export
 * directory). Saved under {@code <zapHome>/crimsonsocks/ui-state.xml}. Writes are merge-based and
 * atomic so multiple panels can save different keys safely.
 */
public class UiStateStore {

    private static final Logger LOGGER = LogManager.getLogger(UiStateStore.class);
    private static final Object LOCK = new Object();
    private static final String FILE_NAME = "ui-state.xml";
    private static final String ROOT = "crimsonsocks-ui";

    private final File file;
    private final ZapXmlConfiguration initial;
    private final Map<String, Object> dirty = new LinkedHashMap<>();

    public UiStateStore() {
        File dir = new File(Constant.getZapHome(), "crimsonsocks");
        this.file = new File(dir, FILE_NAME);
        this.initial = loadInitial(file);
    }

    private static ZapXmlConfiguration loadInitial(File file) {
        try {
            if (file.exists()) {
                return new ZapXmlConfiguration(file);
            }
        } catch (ConfigurationException e) {
            LOGGER.debug("Could not read UI state from {}", file, e);
        }
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setRootElementName(ROOT);
        return config;
    }

    public synchronized String get(String key, String defaultValue) {
        if (dirty.containsKey(key)) {
            Object value = dirty.get(key);
            return value != null ? value.toString() : defaultValue;
        }
        try {
            return initial.getString(key, defaultValue);
        } catch (RuntimeException e) {
            return defaultValue;
        }
    }

    public synchronized int getInt(String key, int defaultValue) {
        String value = get(key, null);
        if (value == null) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    public synchronized void put(String key, Object value) {
        dirty.put(key, value);
    }

    public void save() {
        synchronized (LOCK) {
            Map<String, Object> snapshot;
            synchronized (this) {
                snapshot = new LinkedHashMap<>(dirty);
            }
            if (snapshot.isEmpty()) {
                return;
            }
            File dir = file.getParentFile();
            Path target = file.toPath();
            Path temp = dir != null ? new File(dir, FILE_NAME + ".tmp").toPath() : null;
            try {
                if (dir != null) {
                    Files.createDirectories(dir.toPath());
                }
                ZapXmlConfiguration merged = loadInitial(file);
                for (Map.Entry<String, Object> entry : snapshot.entrySet()) {
                    merged.setProperty(entry.getKey(), entry.getValue());
                }
                if (temp == null) {
                    return;
                }
                merged.save(temp.toFile());
                try {
                    Files.move(temp, target,
                            StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                } catch (AtomicMoveNotSupportedException e) {
                    Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
                }
            } catch (ConfigurationException | IOException e) {
                LOGGER.debug("Could not save UI state to {}", file, e);
                if (temp != null) {
                    try {
                        Files.deleteIfExists(temp);
                    } catch (IOException ignored) {
                        // best effort
                    }
                }
            }
        }
    }
}
