/*
 * (C) Copyright 2006-2026 Nuxeo SA (http://nuxeo.com/) and others.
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
 *
 * Contributors:
 *     Thierry Martins
 */
package org.nuxeo.ecm.platform.ui.web.auth.portal;

import static org.nuxeo.ecm.platform.ui.web.auth.NXAuthConstants.PASSWORD_KEY;
import static org.nuxeo.ecm.platform.ui.web.auth.NXAuthConstants.USERNAME_KEY;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;

import org.apache.commons.lang3.StringUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.nuxeo.ecm.platform.api.login.UserIdentificationInfo;
import org.nuxeo.ecm.platform.ui.web.auth.interfaces.NuxeoAuthenticationPlugin;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

public class SharedSecretAuthenticator implements NuxeoAuthenticationPlugin {

    private static final Logger log = LogManager.getLogger(SharedSecretAuthenticator.class);

    public static final String SECRET_KEY_NAME = "secret";

    public static final String MAX_AGE_KEY_NAME = "maxAge";

    public static final String DIGEST_ALGORITHM_KEY_NAME = "digestAlgorithm";

    public static final String DIGEST_ALGORITHM_DEFAULT = "SHA-512";

    private static final String TOKEN_SEP = ":";

    private static final String TIMESTAMP_SEP = "/";

    protected String usernameKey = USERNAME_KEY;

    protected String passwordKey = PASSWORD_KEY;

    private String secret = "secret";

    private long maxAge = Duration.ofMinutes(5).toSeconds();

    protected String digestAlgorithm = DIGEST_ALGORITHM_DEFAULT;

    @Override
    public List<String> getUnAuthenticatedURLPrefix() {
        return null; // NOSONAR
    }

    @Override
    public Boolean handleLoginPrompt(HttpServletRequest httpRequest, HttpServletResponse httpResponse, String baseURL) {
        return Boolean.FALSE;
    }

    @Override
    public Boolean needLoginPrompt(HttpServletRequest httpRequest) {
        return Boolean.FALSE;
    }

    @Override
    public UserIdentificationInfo handleRetrieveIdentity(HttpServletRequest httpRequest,
            HttpServletResponse httpResponse) {

        log.debug("Entering SharedSecretAuthenticator");

        String auth = httpRequest.getHeader("authorization");
        log.debug("Auth header value = " + auth);

        if (auth != null && auth.toLowerCase().startsWith("basic")) {
            int idx = auth.indexOf(' ');
            String b64userPassword = auth.substring(idx + 1);
            byte[] clearUp = Base64.getDecoder().decode(b64userPassword);
            String userCredentials = new String(clearUp);
            log.debug("user creds = " + userCredentials);
            int idxOfColon = userCredentials.indexOf(':');
            if (idxOfColon > 0 && idxOfColon < userCredentials.length() - 1) {
                String username = userCredentials.substring(0, idxOfColon);
                String fullPassword = userCredentials.substring(idxOfColon + 1);
                int idxOfSlash = fullPassword.indexOf(TIMESTAMP_SEP);
                String timestamp = fullPassword.substring(0, idxOfSlash);
                String password = fullPassword.substring(idxOfSlash + 1);

                if (password != null && validateToken(timestamp, password)) {
                    log.debug("Successfully use shared secret to authenticate " + username);
                    return new UserIdentificationInfo(username);
                }
            }
        }
        return null;
    }

    protected boolean validateToken(String ts, String token) {
        // reconstruct the token
        String clearToken = secret + TOKEN_SEP + ts;

        byte[] hashedToken;
        try {
            hashedToken = MessageDigest.getInstance(digestAlgorithm).digest(clearToken.getBytes());
        } catch (NoSuchAlgorithmException e) {
            log.error("Invalid algorithm: {}", digestAlgorithm);
            return false;
        }
        String base64HashedToken = Base64.getEncoder().encodeToString(hashedToken);

        // check that tokens are the same => we have the same shared key
        if (!base64HashedToken.equals(token)) {
            return false;
        }

        // check time stamp
        long clientTS = Long.parseLong(ts);
        long currentTS = (new Date()).getTime();

        return (currentTS - clientTS) / 1000 <= maxAge;
    }

    @Override
    public void initPlugin(Map<String, String> parameters) {
        if (parameters.containsKey(SECRET_KEY_NAME)) {
            secret = parameters.get(SECRET_KEY_NAME);
        }
        if (parameters.containsKey(MAX_AGE_KEY_NAME)) {
            String maxAgeStr = parameters.get(MAX_AGE_KEY_NAME);
            if (maxAgeStr != null && !maxAgeStr.equals("")) {
                maxAge = Long.parseLong(maxAgeStr);
            }
        }
        if (parameters.containsKey(DIGEST_ALGORITHM_KEY_NAME)) {
            String algo = parameters.get(DIGEST_ALGORITHM_KEY_NAME);
            if (StringUtils.isNotBlank(algo)) {
                digestAlgorithm = algo;
            }
        }
    }

}
