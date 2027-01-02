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
package com.crimsonwall.crimsonsocks.mcp;

import com.crimsonwall.crimsonsocks.ExtensionCrimsonSocks;
import java.util.List;
import java.util.Map;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.Extension;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.zaproxy.addon.mcp.ExtensionMcp;

/** Loads only with the MCP add-on. It registers the tools of this add-on. */
public class ExtensionCrimsonSocksMcp extends ExtensionAdaptor {

    public static final String NAME = "ExtensionCrimsonSocksMcp";

    private McpBridge bridge;

    public ExtensionCrimsonSocksMcp() {
        super(NAME);
    }

    @Override
    public List<Class<? extends Extension>> getDependencies() {
        return List.of(ExtensionCrimsonSocks.class, ExtensionMcp.class);
    }

    private static <T extends Extension> T extension(Class<T> c) {
        return Control.getSingleton().getExtensionLoader().getExtension(c);
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);
        bridge = new McpBridge(extension(ExtensionMcp.class).getToolRegistry(), "socks");
        bridge.add(
                "streams",
                "Lists the captured SOCKS streams.",
                "",
                "read-only",
                Map.of("offset", "First stream", "count", "Number of streams"),
                List.of(),
                args -> McpBridge.view("crimsonsocks", "streams", Map.of("offset", args.getOrDefault("offset", "0"), "count", args.getOrDefault("count", "50"))));
        bridge.add(
                "stream",
                "Gets one SOCKS stream.",
                "",
                "read-only",
                Map.of("id", "Stream ID"),
                List.of("id"),
                args -> McpBridge.view("crimsonsocks", "stream", Map.of("id", args.getOrDefault("id", ""))));
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void unload() {
        if (bridge != null) {
            bridge.removeAll();
        }
    }

    @Override
    public String getUIName() {
        return "CrimsonSocks MCP support";
    }

    @Override
    public String getDescription() {
        return "Gives AI clients the tools of CrimsonSocks.";
    }
}
