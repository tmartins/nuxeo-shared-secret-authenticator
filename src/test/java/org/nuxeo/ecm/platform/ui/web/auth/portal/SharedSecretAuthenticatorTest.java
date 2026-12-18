package org.nuxeo.ecm.platform.ui.web.auth.portal;

import static org.junit.Assert.assertEquals;

import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.Map;

import org.junit.Test;

import jakarta.servlet.http.HttpServletRequest;
import static org.mockito.Mockito.*;


public class SharedSecretAuthenticatorTest {
    private static final String SOME_SECRET = "some_secret";
    
    private static final String SOME_USER = "jdoe";

    @Test
    public void testToken() throws NoSuchAlgorithmException {
        String correctTS = "1797432647013";
        String badTS = "1797432644532";
        String token = "ma+FSBQP+FoTu9CTBjhsZOwYF3mC03iw5rLNPS8xvBn8v50FYpRIEr/lxbDruFF0b2JvSiLWbjhz9vto16fLWg==";

        // test with the correct timestamp
        doTestValidateToken(Boolean.TRUE, "SHA-512", correctTS, token);
        // test with a bad timestamp - someone trying to update it in a new request
        doTestValidateToken(Boolean.FALSE, "SHA-512", badTS, token);

        // first test with maxAge = 60s - will fail because the timestamp is older
        doTestTimestamp(Boolean.FALSE, "SHA-512", correctTS, token, "60");
        // define a maxAge 60s greater the duration between now and where the token was generated
        String maxAge = Long.toString((System.currentTimeMillis() - Long.valueOf(correctTS))/1000 + 60);
        doTestTimestamp(Boolean.TRUE, "SHA-512", correctTS, token, maxAge);
        
    }
    
    @Test
    public void testRequest() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        String BASIC_AUTH_TOKEN = "Basic amRvZToxNzk3NDMyNjQ3MDEzL21hK0ZTQlFQK0ZvVHU5Q1RCamhzWk93WUYzbUMwM2l3NXJMTlBTOHh2Qm44djUwRllwUklFci9seGJEcnVGRjBiMkp2U2lMV2JqaHo5dnRvMTZmTFdnPT0=";
        when(request.getHeader("authorization")).thenReturn(BASIC_AUTH_TOKEN );

        SharedSecretAuthenticator authenticator = getAuthenticator(String.valueOf(Long.MAX_VALUE),
                "SHA-512");
        assertEquals(SOME_USER, authenticator.handleRetrieveIdentity(request, null).getUserName());
    }

    public void doTestTimestamp(Boolean expected, String digestAlgorithm, String ts, String token, String maxAge) {
        SharedSecretAuthenticator authenticator = getAuthenticator(maxAge, digestAlgorithm);

        assertEquals(expected, authenticator.validateToken(ts, token));
    }
    
    public void doTestValidateToken(Boolean expected, String digestAlgorithm, String ts, String token) {
        SharedSecretAuthenticator authenticator = getAuthenticator(String.valueOf(Long.MAX_VALUE),
                digestAlgorithm);

        assertEquals(expected, authenticator.validateToken(ts, token));
    }
    
    
    private SharedSecretAuthenticator getAuthenticator(String maxAge, String digestAlgorithm) {
        SharedSecretAuthenticator portalAuthenticator = new SharedSecretAuthenticator();
        Map<String, String> params = new HashMap<>();
        params.put(SharedSecretAuthenticator.SECRET_KEY_NAME, SOME_SECRET);
        params.put(SharedSecretAuthenticator.MAX_AGE_KEY_NAME, maxAge);
        if (digestAlgorithm != null) {
            params.put(SharedSecretAuthenticator.DIGEST_ALGORITHM_KEY_NAME, digestAlgorithm);
        }
        portalAuthenticator.initPlugin(params);
        return portalAuthenticator;
    }

}