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
package com.crimsonwall.crimsonsocks;

import com.crimsonwall.crimsonsocks.api.CrimsonSocksAPI;
import com.crimsonwall.crimsonsocks.cert.ZapCertProvider;
import com.crimsonwall.crimsonsocks.inspect.HistoryPublisher;
import com.crimsonwall.crimsonsocks.socks.DnsResolver;
import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import com.crimsonwall.crimsonsocks.config.HostRule;
import com.crimsonwall.crimsonsocks.config.HostRuleStorage;
import com.crimsonwall.crimsonsocks.socks.SocksServer;
import com.crimsonwall.crimsonsocks.socks.StreamSession;
import com.crimsonwall.crimsonsocks.ui.CrimsonSocksPanel;
import com.crimsonwall.crimsonsocks.ui.OptionsCrimsonSocksPanel;
import com.crimsonwall.crimsonsocks.ui.OptionsHostRulesPanel;
import java.awt.EventQueue;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.URI;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import javax.swing.ImageIcon;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.SessionChangedListener;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.view.View;
import org.zaproxy.zap.utils.DisplayUtils;

/**
 * Main extension class for the CrimsonSocks SOCKS5 proxy add-on.
 */
public class ExtensionCrimsonSocks extends ExtensionAdaptor {

    private static final Logger LOGGER = LogManager.getLogger(ExtensionCrimsonSocks.class);

    public static final String NAME = "ExtensionCrimsonSocks";
    protected static final String PREFIX = "crimsonsocks";

    private volatile CrimsonSocksParam param;
    private volatile SocksServer socksServer;
    private volatile CrimsonSocksPanel socksPanel;
    private volatile OptionsCrimsonSocksPanel optionsPanel;
    private volatile OptionsHostRulesPanel hostRulesPanel;
    private volatile CrimsonSocksAPI apiImplementor;
    private volatile HostRuleStorage hostRuleStorage;
    private volatile List<HostRule> hostRules = Collections.emptyList();

    @SuppressWarnings("this-escape")
    public ExtensionCrimsonSocks() {
        super(NAME);
        setI18nPrefix(PREFIX);
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);

        this.param = new CrimsonSocksParam();
        extensionHook.addOptionsParamSet(param);

        this.hostRuleStorage = new HostRuleStorage();
        List<HostRule> loaded = hostRuleStorage.load();
        if (loaded.isEmpty()) {
            loaded = HostRuleStorage.createDefaults();
            hostRuleStorage.save(loaded);
        }
        this.hostRules = copyRules(loaded);

        this.socksServer = new SocksServer(param);
        this.socksServer.setHostRules(hostRules);

        // Eagerly initialise ZAP's certificate service so TLS availability is known before the
        // first connection and can be shown in the UI/API.
        ZapCertProvider provider = ZapCertProvider.getInstance();
        provider.configureClientTls(param);
        boolean ok = provider.initialize();
        LOGGER.info("Crimson Socks hooked; TLS interception available: {}",
                ok ? "yes" : "no (" + provider.getLastError() + ")");

        extensionHook.addSessionListener(new SessionReset());

        if (hasView()) {
            CrimsonSocksPanel panel = getSocksPanel();
            extensionHook.getHookView().addStatusPanel(panel);
            extensionHook.getHookView().addOptionPanel(getOptionsPanel());
            extensionHook.getHookView().addOptionPanel(getHostRulesPanel());
            socksServer.addSessionListener(panel);
        }

        try {
            this.apiImplementor = new CrimsonSocksAPI(this);
            extensionHook.addApiImplementor(apiImplementor);
            LOGGER.info("Crimson Socks API registered");
        } catch (Exception e) {
            LOGGER.warn("Failed to register API", e);
        }
    }

    /** History IDs are only valid in the ZAP session that made them. */
    private final class SessionReset implements SessionChangedListener {
        @Override
        public void sessionAboutToChange(Session session) {
            HistoryPublisher.discardPending();
        }

        @Override
        public void sessionChanged(Session session) {
            SocksServer server = socksServer;
            // Exchanges that are still in work belong to the old ZAP session.
            HistoryPublisher.newSessionGeneration();
            if (server != null) {
                server.clearHistoryIds();
            }
        }

        @Override
        public void sessionScopeChanged(Session session) {
            // Nothing to do.
        }

        @Override
        public void sessionModeChanged(Control.Mode mode) {
            // Replay and probe read the mode when they run.
        }
    }

    private static List<HostRule> copyRules(List<HostRule> source) {
        List<HostRule> copies = new ArrayList<>();
        if (source != null) {
            for (HostRule rule : source) {
                copies.add(rule.copy());
            }
        }
        return copies;
    }

    @Override
    public void postInit() {
        super.postInit();
        if (param != null && param.isEnabled()) {
            try {
                startServer();
            } catch (Exception e) {
                LOGGER.error("Failed to auto-start SOCKS server: {}", e.getMessage());
                updatePanelStatus();
                if (hasView() && View.isInitialised()) {
                    EventQueue.invokeLater(() -> View.getSingleton().showWarningDialog(
                            "Crimson Socks failed to start: " + e.getMessage()));
                }
            }
        }
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void unload() {
        super.unload();
        SocksServer server = socksServer;
        CrimsonSocksPanel panel = socksPanel;
        if (panel != null) {
            server.removeSessionListener(panel);
            panel.cleanup();
        }
        if (server != null) {
            server.stop();
            server.shutdownResolver();
        }
        DnsResolver.shutdown();
        ZapCertProvider.reset();
        cachedIcon = null;
        socksServer = null;
        socksPanel = null;
        optionsPanel = null;
        hostRulesPanel = null;
        apiImplementor = null;
        hostRuleStorage = null;
        param = null;
        LOGGER.info("Crimson Socks extension unloaded");
    }

    @Override
    public String getAuthor() {
        return "Renico Koen / CrimsonWall";
    }

    @Override
    public String getDescription() {
        return getMessages().getString(PREFIX + ".desc");
    }

    @Override
    public URL getURL() {
        try {
            return URI.create("https://github.com/crimsonwall/crimsonsocks").toURL();
        } catch (Exception e) {
            return null;
        }
    }

    // --- Server management ---

    /**
     * Starts the SOCKS5 server.
     *
     * @throws Exception if the server cannot bind
     */
    public void startServer() throws Exception {
        SocksServer server = socksServer;
        if (server == null) {
            throw new IllegalStateException("Extension not hooked");
        }
        server.start();
        if (param != null) {
            param.setEnabled(true);
        }
        updatePanelStatus();
    }

    public void stopServer() {
        SocksServer server = socksServer;
        if (server != null) {
            server.stop();
        }
        if (param != null) {
            param.setEnabled(false);
        }
        updatePanelStatus();
    }

    /**
     * Applies already-saved parameter changes: starts, stops or restarts the server as required.
     * Other settings (auth, inspection, TLS, capture limits, upstream) apply to new connections.
     *
     * @throws Exception if the server is enabled but fails to start
     */
    public void applySettings() throws Exception {
        SocksServer server = socksServer;
        if (server == null || param == null) {
            return;
        }
        ZapCertProvider.getInstance().configureClientTls(param);
        boolean running = server.isRunning();
        boolean want = param.isEnabled();
        if (!want) {
            if (running) {
                server.stop();
            }
            updatePanelStatus();
            return;
        }
        if (running) {
            if (!server.bindSettingsChanged()) {
                // Authentication can be off now. Then this call stops the server and fails.
                try {
                    server.enforceListenerAuth();
                } finally {
                    updatePanelStatus();
                }
                return;
            }
            server.stop();
        }
        try {
            server.start();
        } finally {
            updatePanelStatus();
        }
    }

    /** Restarts the server if it is currently running. */
    public void restartServer() {
        SocksServer server = socksServer;
        if (server == null) {
            return;
        }
        boolean wasRunning = server.isRunning();
        server.stop();
        if (wasRunning && param != null && param.isEnabled()) {
            try {
                server.start();
            } catch (Exception e) {
                LOGGER.error("Failed to restart SOCKS server: {}", e.getMessage());
                if (hasView() && View.isInitialised()) {
                    EventQueue.invokeLater(() -> View.getSingleton().showWarningDialog(
                            "Failed to restart Crimson Socks server: " + e.getMessage()));
                }
            }
        }
        updatePanelStatus();
    }

    public boolean isServerRunning() {
        SocksServer server = socksServer;
        return server != null && server.isRunning();
    }

    public String getLastError() {
        SocksServer server = socksServer;
        return server != null ? server.getLastError() : null;
    }

    public int getActiveStreamCount() {
        SocksServer server = socksServer;
        return server != null ? server.getActiveSessionCount() : 0;
    }

    public List<StreamSession> getStreams(int offset, int count) {
        SocksServer server = socksServer;
        return server != null ? server.getSessions(offset, count) : Collections.emptyList();
    }

    public StreamSession getStream(long id) {
        SocksServer server = socksServer;
        return server != null ? server.getSession(id) : null;
    }

    public int getStreamCount() {
        SocksServer server = socksServer;
        return server != null ? server.getSessionCount() : 0;
    }

    /** Removes closed/error sessions from history; active sessions remain visible. */
    public void clearHistory() {
        SocksServer server = socksServer;
        if (server != null) {
            server.clearHistory();
        }
        updatePanelStatus();
    }

    /** Legacy alias for API compatibility. */
    public void clearStreams() {
        clearHistory();
    }

    /** Closes all active sessions and clears the retained history. */
    public void disconnectAll() {
        SocksServer server = socksServer;
        if (server != null) {
            server.disconnectAll();
        }
        updatePanelStatus();
    }

    public boolean closeStream(long id) {
        SocksServer server = socksServer;
        boolean closed = server != null && server.closeSession(id);
        updatePanelStatus();
        return closed;
    }

    /** Returns whether ZAP's certificate service is available for TLS interception. */
    public boolean isTlsAvailable() {
        return ZapCertProvider.getInstance().isAvailable();
    }

    public String getTlsError() {
        return ZapCertProvider.getInstance().getLastError();
    }

    /**
     * Exports the ZAP root CA certificate to the given path.
     */
    public void exportCaCert(Path path) throws Exception {
        if (path == null) {
            throw new IllegalArgumentException("Output path must not be null");
        }
        try {
            Object extNetwork = Control.getSingleton()
                    .getExtensionLoader()
                    .getExtensionByClassName("org.zaproxy.addon.network.ExtensionNetwork");
            if (extNetwork == null) {
                throw new IllegalStateException("ZAP network add-on is not available");
            }
            Method method = extNetwork.getClass().getMethod("writeRootCaCertAsPem", Path.class);
            Path parent = path.toAbsolutePath().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            method.invoke(extNetwork, path);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause() != null ? e.getCause() : e;
            throw new Exception(cause.getMessage() != null
                    ? cause.getMessage() : cause.getClass().getSimpleName(), cause);
        } catch (Exception e) {
            if (e instanceof IllegalArgumentException || e instanceof IllegalStateException) {
                throw e;
            }
            throw new Exception(e.getMessage() != null
                    ? e.getMessage() : e.getClass().getSimpleName(), e);
        }
    }

    /** Notifies the UI that settings changed through the API. */
    public void settingsChanged() {
        updatePanelStatus();
        CrimsonSocksPanel panel = socksPanel;
        if (panel != null) {
            panel.refreshOnboarding();
        }
    }

    private void updatePanelStatus() {
        CrimsonSocksPanel panel = socksPanel;
        if (panel != null) {
            panel.updateStatus();
        }
    }

    // --- Host rules ---

    public List<HostRule> getHostRules() {
        return copyRules(hostRules);
    }

    public void setHostRules(List<HostRule> rules) {
        this.hostRules = copyRules(rules);
        SocksServer server = socksServer;
        if (server != null) {
            server.setHostRules(hostRules);
        }
    }

    /**
     * Adds an exact-match host rule at the top of the rule list and persists it.
     *
     * @param host destination hostname/IP
     * @param inspect true to inspect, false to pass through
     * @return the created rule, or null if the host is empty
     */
    public synchronized HostRule addHostRuleForHost(String host, boolean inspect) {
        if (host == null || host.trim().isEmpty()) {
            return null;
        }
        String trimmed = host.trim();
        List<HostRule> rules = new ArrayList<>(hostRules);
        String baseName = trimmed;
        String name = baseName;
        int n = 2;
        while (ruleNameExists(rules, name)) {
            name = baseName + " (" + n++ + ")";
        }
        HostRule rule = new HostRule(
                name, java.util.regex.Pattern.quote(trimmed), true, inspect);
        rules.add(0, rule);
        setHostRules(rules);
        saveHostRules();
        return rule;
    }

    private static boolean ruleNameExists(List<HostRule> rules, String name) {
        for (HostRule rule : rules) {
            if (rule.getName().equalsIgnoreCase(name)) {
                return true;
            }
        }
        return false;
    }

    public void saveHostRules() {
        HostRuleStorage storage = hostRuleStorage;
        if (storage != null) {
            storage.save(hostRules);
        }
    }

    /** Exports settings and host rules to a portable JSON profile. */
    public void exportProfile(Path path) throws java.io.IOException {
        com.crimsonwall.crimsonsocks.config.ConfigProfile.exportTo(path, param, hostRules);
    }

    /** Imports settings and host rules from a JSON profile and applies them. */
    public void importProfile(Path path) throws Exception {
        com.crimsonwall.crimsonsocks.config.ConfigProfile.importFrom(path, this);
        settingsChanged();
    }

    // --- Lazy UI getters ---

    public synchronized CrimsonSocksPanel getSocksPanel() {
        if (socksPanel == null) {
            socksPanel = new CrimsonSocksPanel(this);
        }
        return socksPanel;
    }

    public synchronized OptionsCrimsonSocksPanel getOptionsPanel() {
        if (optionsPanel == null) {
            optionsPanel = new OptionsCrimsonSocksPanel(this);
        }
        return optionsPanel;
    }

    public synchronized OptionsHostRulesPanel getHostRulesPanel() {
        if (hostRulesPanel == null) {
            hostRulesPanel = new OptionsHostRulesPanel(this);
        }
        return hostRulesPanel;
    }

    public CrimsonSocksParam getParam() {
        return param;
    }

    public SocksServer getServer() {
        return socksServer;
    }

    private static volatile ImageIcon cachedIcon;

    public static ImageIcon getIcon() {
        if (cachedIcon == null) {
            try {
                cachedIcon = new ImageIcon(DisplayUtils.getScaledIcon(
                        ExtensionCrimsonSocks.class.getResource("crimsonsocks-icon.png")).getImage());
            } catch (RuntimeException e) {
                LOGGER.debug("Could not load Crimson Socks icon", e);
                cachedIcon = new ImageIcon();
            }
        }
        return cachedIcon;
    }
}
