package by.shved.authenticationserviceadv.security;

import by.shved.authenticationserviceadv.config.property.InternalSecurityProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

import static org.junit.jupiter.api.Assertions.*;

@ExtendWith(MockitoExtension.class)
class InternalAuthenticationFilterTest extends AbstractSecurityFilterTest {
    private static final String SECRET = "test-internal-secret-with-length-more-than-32-chars";
    private static final String INTERNAL_SECRET_HEADER = "X-Internal-Secret";

    private InternalAuthenticationFilter filter;

    @BeforeEach
    void setUp() {
        filter = new InternalAuthenticationFilter(new InternalSecurityProperties(SECRET), authenticationEntryPoint);
    }

    @Test
    void doFilter_whenSecretHeaderIsAbsent_continuesFilterChain() throws Exception {
        executeFilter(filter);

        assertFilterChainContinued();
        assertNoAuthentication();
        verifyEntryPointNotInvoked();
    }

    @Test
    void doFilter_whenSecretIsValid_authenticatesInternalService() throws Exception {
        addHeader(INTERNAL_SECRET_HEADER, SECRET);

        executeFilter(filter);

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        assertNotNull(authentication);
        assertEquals("api-gateway", authentication.getPrincipal());
        assertTrue(authentication.isAuthenticated());
        assertTrue(authentication.getAuthorities().stream()
                .anyMatch(authority ->
                        authority.getAuthority().equals("INTERNAL_SERVICE")));
        assertFilterChainContinued();
        verifyEntryPointNotInvoked();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "wrong-secret",
            "",
            SECRET + "something"
    })
    void doFilter_whenSecretIsInvalid_rejectsAuthentication(String secret) throws Exception {
        addHeader(INTERNAL_SECRET_HEADER, secret);

        executeFilter(filter);

        assertFilterChainStopped();
        assertNoAuthentication();
        verifyEntryPointInvoked();
    }
}