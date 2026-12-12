package by.shved.authenticationserviceadv.controller;

import by.shved.authenticationserviceadv.config.property.AdminProperties;
import by.shved.authenticationserviceadv.config.property.InternalSecurityProperties;
import by.shved.authenticationserviceadv.dto.token.TokenResponse;
import by.shved.authenticationserviceadv.entity.UserCredentialsEntity;
import by.shved.authenticationserviceadv.entity.UserRole;
import by.shved.authenticationserviceadv.repository.UserCredentialsRepository;
import by.shved.authenticationserviceadv.util.TestContainersConfiguration;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;

import java.util.concurrent.atomic.AtomicLong;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

@SpringBootTest
@AutoConfigureMockMvc
@Import(TestContainersConfiguration.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
public abstract class AbstractIntegrationTest {
    protected static final String AUTHENTICATION_SERVICE_URL = "/api/v1/auth";
    protected static final String TEST_PASSWORD = "password123";
    private static final AtomicLong SEQUENCE = new AtomicLong(1000);

    @Autowired
    protected MockMvc mockMvc;
    @Autowired
    protected ObjectMapper objectMapper;
    @Autowired
    protected UserCredentialsRepository userCredentialsRepository;
    @Autowired
    protected PasswordEncoder passwordEncoder;
    @Autowired
    protected AdminProperties adminProperties;
    @Autowired
    protected InternalSecurityProperties internalSecurityProperties;

    protected String internalSecret;

    @BeforeEach
    void setUpInternalSecret() {
        internalSecret = internalSecurityProperties.secret();
    }

    protected UserCredentialsEntity createUserCredentials() {
        UserCredentialsEntity credentials = new UserCredentialsEntity();

        credentials.setUserId(uniqueUserId());
        credentials.setLogin(uniqueLogin());
        credentials.setPasswordHash(passwordEncoder.encode(TEST_PASSWORD));
        credentials.setRole(UserRole.ROLE_USER);

        return userCredentialsRepository.saveAndFlush(credentials);
    }

    protected String uniqueLogin() {
        return "user-" + SEQUENCE.incrementAndGet() + "@test.com";
    }

    protected long uniqueUserId() {
        return SEQUENCE.incrementAndGet();
    }

    protected TokenResponse login(UserCredentialsEntity credentials) throws Exception {
        String response = mockMvc.perform(post(AUTHENTICATION_SERVICE_URL + "/login")
                        .header("X-Internal-Secret", internalSecret)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginRequest(credentials.getLogin(), TEST_PASSWORD)))
                .andReturn()
                .getResponse()
                .getContentAsString();
        return objectMapper.readValue(response, TokenResponse.class);
    }

    protected String loginRequest(String login, String password) {
        return """
                {
                    "login": "%s",
                    "password": "%s"
                }
                """.formatted(login, password);
    }

    protected String credentialsRequest(long userId, String login, String password) {
        return """
                {
                    "userId": %d,
                    "login": "%s",
                    "password": "%s"
                }
                """.formatted(userId, login, password);
    }

    protected String refreshTokenRequest(String refreshToken) {
        return """
                {
                    "refreshToken": "%s"
                }
                """.formatted(refreshToken);
    }
}
