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
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonsocks.ExtensionCrimsonSocks;
import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import com.crimsonwall.crimsonsocks.socks.SocksServer;
import org.zaproxy.zap.utils.ZapXmlConfiguration;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.ResourceBundle;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.I18N;

/** Each options page must fit the ZAP options window and must show no HTML as text. */
class OptionsLayoutTest {

    @TempDir static Path home;

    @Test
    void optionsPagesFitTheWindow() throws Exception {
        Constant.setZapHome(home.toString());
        // Load the model first. It replaces the messages.
        org.parosproxy.paros.model.Model.getSingleton();
        Constant.messages = new I18N(Locale.ENGLISH);
        Constant.messages.addMessageBundle(
                "crimsonsocks",
                ResourceBundle.getBundle(
                        "com.crimsonwall.crimsonsocks.resources.Messages", Locale.ENGLISH));
        List<String> problems = new ArrayList<>();
        Throwable[] failure = new Throwable[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    try {
                        ExtensionCrimsonSocks extension = new ExtensionCrimsonSocks();
                        CrimsonSocksParam param = new CrimsonSocksParam();
                        param.load(new ZapXmlConfiguration());
                        set(extension, "param", param);
                        set(extension, "socksServer", new SocksServer(param));
                        problems.addAll(LayoutCheck.literalHtml(extension.getSocksPanel()));
                        var options = extension.getOptionsPanel();
                        options.initParam(null);
                        problems.addAll(LayoutCheck.problems(options, "socks"));
                        var rules = extension.getHostRulesPanel();
                        rules.initParam(null);
                        problems.addAll(LayoutCheck.problems(rules, "socks-rules"));
                    } catch (Exception e) {
                        failure[0] = e;
                    }
                });
        if (failure[0] != null) {
            throw new AssertionError(failure[0]);
        }
        assertEquals("", String.join("\n", problems));
    }

    /**
     * Checks the width under the real ZAP look and feel.
     *
     * <p>FlatLaf asks for more width than the default test look and feel. ZAP's options window
     * gives the page only 528 px, so the page must ask for no more than 520 px here.
     */
    @Test
    void optionsPageFitsUnderFlatLaf() throws Exception {
        Constant.setZapHome(home.toString());
        org.parosproxy.paros.model.Model.getSingleton();
        Constant.messages = new I18N(Locale.ENGLISH);
        Constant.messages.addMessageBundle(
                "crimsonsocks",
                ResourceBundle.getBundle(
                        "com.crimsonwall.crimsonsocks.resources.Messages", Locale.ENGLISH));
        int[] width = new int[1];
        Throwable[] failure = new Throwable[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    javax.swing.LookAndFeel original = UIManager.getLookAndFeel();
                    try {
                        UIManager.setLookAndFeel("com.formdev.flatlaf.FlatLightLaf");
                        ExtensionCrimsonSocks extension = new ExtensionCrimsonSocks();
                        CrimsonSocksParam param = new CrimsonSocksParam();
                        param.load(new ZapXmlConfiguration());
                        set(extension, "param", param);
                        set(extension, "socksServer", new SocksServer(param));
                        var options = extension.getOptionsPanel();
                        options.initParam(null);
                        width[0] = options.getPreferredSize().width;
                    } catch (Exception e) {
                        failure[0] = e;
                    } finally {
                        // Put the look and feel back so other tests are not affected.
                        try {
                            UIManager.setLookAndFeel(original);
                        } catch (Exception ignored) {
                            // The previous look and feel always installs again without error.
                        }
                    }
                });
        if (failure[0] != null) {
            throw new AssertionError(failure[0]);
        }
        assertTrue(width[0] <= 520, "Crimson Socks options page asks for a width of " + width[0]);
    }

    private static void set(Object target, String name, Object value) throws Exception {
        java.lang.reflect.Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }
}
