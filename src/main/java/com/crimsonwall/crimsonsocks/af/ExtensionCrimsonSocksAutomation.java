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
package com.crimsonwall.crimsonsocks.af;

import com.crimsonwall.crimsonsocks.ExtensionCrimsonSocks;
import java.util.List;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.Extension;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.zaproxy.addon.automation.ExtensionAutomation;

/** Registers the CrimsonSocks Automation Framework job when the automation add-on is present. */
public class ExtensionCrimsonSocksAutomation extends ExtensionAdaptor {

    private static final Logger LOGGER =
            LogManager.getLogger(ExtensionCrimsonSocksAutomation.class);
    public static final String NAME = "ExtensionCrimsonSocksAutomation";

    private CrimsonSocksAutomationJob job;

    public ExtensionCrimsonSocksAutomation() {
        super(NAME);
    }

    @Override
    public List<Class<? extends Extension>> getDependencies() {
        return List.of(ExtensionAutomation.class, ExtensionCrimsonSocks.class);
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void postInit() {
        super.postInit();
        ExtensionAutomation automation = Control.getSingleton()
                .getExtensionLoader().getExtension(ExtensionAutomation.class);
        ExtensionCrimsonSocks main = Control.getSingleton()
                .getExtensionLoader().getExtension(ExtensionCrimsonSocks.class);
        if (automation == null || main == null) {
            LOGGER.warn("Crimson Socks automation job not registered: missing extension");
            return;
        }
        job = new CrimsonSocksAutomationJob(main);
        automation.registerAutomationJob(job);
    }

    @Override
    public void unload() {
        ExtensionAutomation automation = Control.getSingleton()
                .getExtensionLoader().getExtension(ExtensionAutomation.class);
        if (automation != null && job != null) {
            automation.unregisterAutomationJob(job);
        }
        job = null;
        super.unload();
    }

    @Override
    public String getDescription() {
        return "Automation Framework job for Crimson Socks configuration and lifecycle.";
    }
}
