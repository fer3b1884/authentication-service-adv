package by.shved.authenticationserviceadv.controller;

import by.shved.authenticationserviceadv.dto.token.TokenResponse;
import by.shved.authenticationserviceadv.entity.UserCredentialsEntity;
import by.shved.authenticationserviceadv.entity.UserRole;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;

import static org.assertj.core.api.AssertionsForClassTypes.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

class AuthenticationControllerIntegrationTest extends AbstractIntegrationTest {
    @Test
    void adminInitializer_whenApplicationStarts_createsAdmin() {
        UserCredentialsEntity admin = userCredentialsRepository
                .findByLogin(adminProperties.login())
                .orElseThrow();
        assertThat(admin.getUserId()).isEqualTo(adminProperties.userId());
        assertThat(admin.getRole()).isEqualTo(UserRole.ROLE_ADMIN);
        assertThat(passwordEncoder.matches(adminProperties.password(), admin.getPasswordHash())).isTrue();
    }

    @Test
    void saveCredentials_whenRequestIsValid_createsCredentials() throws Exception {
        long userId = uniqueUserId();
        String login = uniqueLogin();

        mockMvc.perform(post(AUTHENTICATION_SERVICE_URL + "/credentials")
                        .header("X-Internal-Secret", internalSecret)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(credentialsRequest(userId, login, TEST_PASSWORD)))
                .andExpect(status().isCreated());

        UserCredentialsEntity savedCredentials = userCredentialsRepository
                .findByLogin(login)
                .orElseThrow();
        assertThat(savedCredentials.getUserId()).isEqualTo(userId);
        assertThat(savedCredentials.getRole()).isEqualTo(UserRole.ROLE_USER);
        assertThat(savedCredentials.getPasswordHash()).isNotEqualTo(TEST_PASSWORD);
        assertThat(passwordEncoder.matches(TEST_PASSWORD, savedCredentials.getPasswordHash())).isTrue();
    }

    @Test
    void login_whenCredentialsAreValid_returnsTokens() throws Exception {
        UserCredentialsEntity credentials = createUserCredentials();

        TokenResponse response = login(credentials);

        assertThat(response.accessToken()).isNotBlank();
        assertThat(response.refreshToken()).isNotBlank();
        assertThat(response.tokenType()).isNotBlank();
        assertThat(response.expiresIn()).isPositive();
    }

    @Test
    void login_whenPasswordIsInvalid_returnsUnauthorized() throws Exception {
        UserCredentialsEntity credentials = createUserCredentials();

        mockMvc.perform(post(AUTHENTICATION_SERVICE_URL + "/login")
                        .header("X-Internal-Secret", internalSecret)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginRequest(credentials.getLogin(), "wrong-password")))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void login_whenUserDoesNotExist_returnsUnauthorized() throws Exception {
        mockMvc.perform(post(AUTHENTICATION_SERVICE_URL + "/login")
                        .header("X-Internal-Secret", internalSecret)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginRequest(uniqueLogin(), TEST_PASSWORD)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void validate_whenAccessTokenIsValid_returnsValid() throws Exception {
        UserCredentialsEntity credentials = createUserCredentials();
        TokenResponse tokens = login(credentials);

        mockMvc.perform(post(AUTHENTICATION_SERVICE_URL + "/validate")
                        .header("X-Internal-Secret", internalSecret)
                        .header("Authorization", "Bearer " + tokens.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true))
                .andExpect(jsonPath("$.userId").value(credentials.getUserId()))
                .andExpect(jsonPath("$.role").value(UserRole.ROLE_USER.name()));
    }

    @Test
    void validate_whenTokenIsInvalid_returnsUnauthorized() throws Exception {
        mockMvc.perform(post(AUTHENTICATION_SERVICE_URL + "/validate")
                        .header("X-Internal-Secret", internalSecret)
                        .header("Authorization", "Bearer invalid-token"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.valid").value(false));
    }

    @Test
    void validate_whenAuthorizationHeaderIsMissing_returnsBadRequest() throws Exception {
        mockMvc.perform(post(AUTHENTICATION_SERVICE_URL + "/validate")
                        .header("X-Internal-Secret", internalSecret))
                .andExpect(status().isBadRequest());
    }

    @Test
    void validate_whenAuthorizationHeaderHasInvalidFormat_returnsUnauthorized() throws Exception {
        mockMvc.perform(post(AUTHENTICATION_SERVICE_URL + "/validate")
                        .header("X-Internal-Secret", internalSecret)
                        .header("Authorization", "invalid-format"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.valid").value(false));
    }

    @Test
    void refresh_whenRefreshTokenIsValid_returnsNewTokens() throws Exception {
        UserCredentialsEntity credentials = createUserCredentials();
        TokenResponse oldTokens = login(credentials);

        String response = mockMvc.perform(post(AUTHENTICATION_SERVICE_URL + "/refresh")
                        .header("X-Internal-Secret", internalSecret)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(refreshTokenRequest(oldTokens.refreshToken())))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString();

        TokenResponse newTokens = objectMapper.readValue(response, TokenResponse.class);
        assertThat(newTokens.accessToken()).isNotBlank();
        assertThat(newTokens.refreshToken()).isNotBlank();
        assertThat(newTokens.accessToken()).isNotEqualTo(oldTokens.accessToken());
        assertThat(newTokens.refreshToken()).isNotEqualTo(oldTokens.refreshToken());
    }

    @Test
    void refresh_whenRefreshTokenIsInvalid_returnsUnauthorized() throws Exception {
        mockMvc.perform(post(AUTHENTICATION_SERVICE_URL + "/refresh")
                        .header("X-Internal-Secret", internalSecret)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(refreshTokenRequest("invalid-token")))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void login_whenInternalSecretIsMissing_returnsUnauthorized() throws Exception {
        UserCredentialsEntity credentials = createUserCredentials();

        mockMvc.perform(post(AUTHENTICATION_SERVICE_URL + "/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginRequest(credentials.getLogin(), TEST_PASSWORD)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void login_whenInternalSecretIsInvalid_returnsUnauthorized() throws Exception {
        UserCredentialsEntity credentials = createUserCredentials();

        mockMvc.perform(post(AUTHENTICATION_SERVICE_URL + "/login")
                        .header("X-Internal-Secret", "invalid-secret")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginRequest(credentials.getLogin(), TEST_PASSWORD)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void refresh_whenTokenWasAlreadyUsed_returnsUnauthorized() throws Exception {
        UserCredentialsEntity credentials = createUserCredentials();
        TokenResponse oldTokens = login(credentials);

        mockMvc.perform(post(AUTHENTICATION_SERVICE_URL + "/refresh")
                        .header("X-Internal-Secret", internalSecret)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(refreshTokenRequest(oldTokens.refreshToken())))
                .andExpect(status().isOk());

        mockMvc.perform(post(AUTHENTICATION_SERVICE_URL + "/refresh")
                        .header("X-Internal-Secret", internalSecret)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(refreshTokenRequest(oldTokens.refreshToken())))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void saveCredentials_whenLoginAlreadyExists_returnsConflict() throws Exception {
        UserCredentialsEntity existingCredentials = createUserCredentials();

        mockMvc.perform(post(AUTHENTICATION_SERVICE_URL + "/credentials")
                        .header("X-Internal-Secret", internalSecret)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(credentialsRequest(
                                uniqueUserId(),
                                existingCredentials.getLogin(),
                                TEST_PASSWORD
                        )))
                .andExpect(status().isConflict());
    }

    @Test
    void saveCredentials_whenRequestIsInvalid_returnsBadRequest() throws Exception {
        mockMvc.perform(post(AUTHENTICATION_SERVICE_URL + "/credentials")
                        .header("X-Internal-Secret", internalSecret)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                            {
                                "userId": -1,
                                "login": "",
                                "password": ""
                            }
                            """))
                .andExpect(status().isBadRequest());
    }
}