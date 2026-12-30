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
package com.crimsonwall.crimsonsocks.socks;

import java.io.IOException;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.model.Model;

/** Applies the ZAP mode to requests that the add-on starts itself (replay, probe, test). */
final class TargetPolicy {

    private TargetPolicy() {}

    /**
     * Stops a request that the ZAP mode does not allow.
     *
     * @throws IOException in Safe mode, or in Protected mode for a target out of scope
     */
    static void check(boolean tls, String host, int port) throws IOException {
        Control control = Control.getSingleton();
        if (control == null) {
            return; // ZAP is not running, for example in a unit test.
        }
        Control.Mode mode = control.getMode();
        if (mode == Control.Mode.safe) {
            throw new IOException("ZAP is in Safe mode. No request is sent.");
        }
        if (mode == Control.Mode.protect) {
            String scheme = tls ? "https" : "http";
            String name = host.indexOf(':') >= 0 && !host.startsWith("[")
                    ? "[" + host + "]" : host;
            String suffix = port == (tls ? 443 : 80) ? "" : ":" + port;
            if (!Model.getSingleton().getSession()
                    .isInScope(scheme + "://" + name + suffix + "/")) {
                throw new IOException("ZAP is in Protected mode. The target is not in scope.");
            }
        }
    }
}
