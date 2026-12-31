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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import com.crimsonwall.crimsonsocks.ExtensionCrimsonSocks;
import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import com.crimsonwall.crimsonsocks.socks.SocksServer;
import com.crimsonwall.crimsonsocks.socks.StreamSession;
import java.awt.GraphicsEnvironment;
import java.lang.reflect.Field;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.util.Locale;
import java.util.ResourceBundle;
import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.I18N;

/** Builds every panel, options panel and menu. It shows no window. */
class UiBuildTest {

    @TempDir
    static Path home;

    private ExtensionCrimsonSocks extension;

    @BeforeEach
    void create() throws Exception {
        Constant.setZapHome(home.toString());
        I18N messages = new I18N(Locale.ENGLISH);
        messages.addMessageBundle("crimsonsocks", ResourceBundle.getBundle(
                "com.crimsonwall.crimsonsocks.resources.Messages"));
        Constant.messages = messages;
        extension = new ExtensionCrimsonSocks();
        CrimsonSocksParam param = new CrimsonSocksParam();
        param.load(new org.zaproxy.zap.utils.ZapXmlConfiguration());
        set("param", param);
        set("socksServer", new SocksServer(param));
    }

    private void set(String name, Object value) throws Exception {
        Field field = ExtensionCrimsonSocks.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(extension, value);
    }

    private static JMenuItem item(JPopupMenu menu, String key) {
        String text = Constant.messages.getString(key);
        for (java.awt.Component c : menu.getComponents()) {
            if (c instanceof JMenuItem item && text.equals(item.getText())) {
                return item;
            }
        }
        throw new AssertionError("No menu item " + text);
    }

    private static StreamSession session(int maxCapture) {
        return new StreamSession(
                InetSocketAddress.createUnresolved("127.0.0.1", 40000),
                InetSocketAddress.createUnresolved("crimsonwall.com", 443),
                StreamSession.Mode.INSPECT, maxCapture);
    }

    @Test
    void buildsAllPanelsAndMenus() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            CrimsonSocksPanel panel = extension.getSocksPanel();
            assertNotNull(extension.getOptionsPanel());
            assertNotNull(extension.getHostRulesPanel());
            assertTrue(panel.createSettingsMenu().getComponentCount() > 0);
            // No selection.
            assertFalse(item(panel.createExportMenu(null),
                    "crimsonsocks.export.selectedPcap").isEnabled());
            // A stream without data.
            StreamSession empty = session(1024);
            assertFalse(item(panel.createStreamMenu(empty),
                    "crimsonsocks.menu.exportPcap").isEnabled());
            // Capture chunks only. The raw buffers are empty.
            StreamSession chunks = session(0);
            chunks.addCaptureChunk(false, new byte[] {1, 2, 3}, 0, 3);
            assertEquals(0, chunks.getCaptureDownLength());
            assertTrue(item(panel.createStreamMenu(chunks),
                    "crimsonsocks.menu.exportPcap").isEnabled());
            assertTrue(item(panel.createExportMenu(chunks),
                    "crimsonsocks.export.selectedPcap").isEnabled());
        });
    }

    @Test
    void buildsTheProbeDialog() throws Exception {
        assumeFalse(GraphicsEnvironment.isHeadless(), "a dialog needs a display");
        SwingUtilities.invokeAndWait(
                () -> new ProbeDialog(null, extension, session(0)).dispose());
    }
}
