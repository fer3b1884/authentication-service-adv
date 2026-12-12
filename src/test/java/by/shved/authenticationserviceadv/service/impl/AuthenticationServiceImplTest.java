package by.shved.authenticationserviceadv.service.impl;

import by.shved.authenticationserviceadv.config.property.JwtProperties;
import by.shved.authenticationserviceadv.dto.credentials.LoginRequest;
import by.shved.authenticationserviceadv.dto.token.RefreshTokenRequest;
import by.shved.authenticationserviceadv.dto.token.TokenResponse;
import by.shved.authenticationserviceadv.dto.token.TokenValidationResponse;
import by.shved.authenticationserviceadv.entity.RefreshTokenEntity;
import by.shved.authenticationserviceadv.entity.TokenType;
import by.shved.authenticationserviceadv.entity.UserCredentialsEntity;
import by.shved.authenticationserviceadv.entity.UserRole;
import by.shved.authenticationserviceadv.exception.InvalidTokenException;
import by.shved.authenticationserviceadv.repository.RefreshTokenRepository;
import by.shved.authenticationserviceadv.repository.UserCredentialsRepository;
import by.shved.authenticationserviceadv.service.jwt.JwtPayload;
import by.shved.authenticationserviceadv.service.jwt.JwtService;
import by.shved.authenticationserviceadv.service.token.RefreshTokenRevocationService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthenticationServiceImplTest {
    private static final String SECRET = Base64.getEncoder().encodeToString(
            "0123456789abcdef0123456789abcdef".getBytes()
    );

    @Mock
    private UserCredentialsRepository userCredentialsRepository;
    @Mock
    private RefreshTokenRepository refreshTokenRepository;
    @Mock
    private RefreshTokenRevocationService refreshTokenRevocationService;
    @Mock
    private PasswordEncoder passwordEncoder;
    @Mock
    private JwtService jwtService;

    private AuthenticationServiceImpl authenticationService;
    private UserCredentialsEntity credentials;
    private JwtProperties jwtProperties;


    @BeforeEach
    void setUp() {
        jwtProperties = new JwtProperties(SECRET, Duration.ofMinutes(15), Duration.ofDays(7));

        authenticationService = new AuthenticationServiceImpl(
                userCredentialsRepository,
                refreshTokenRepository,
                refreshTokenRevocationService,
                passwordEncoder,
                jwtService,
                jwtProperties
        );

        credentials = new UserCredentialsEntity();
        credentials.setUserId(1L);
        credentials.setLogin("test-user");
        credentials.setPasswordHash("encoded-password");
        credentials.setRole(UserRole.ROLE_USER);
    }

    @Test
    void login_validCredentials_returnsTokens() {
        LoginRequest request = new LoginRequest("test-user", "password");

        when(userCredentialsRepository.findByLogin("test-user")).thenReturn(Optional.of(credentials));
        when(passwordEncoder.matches("password", "encoded-password"))
                .thenReturn(true);
        when(jwtService.generateAccessToken(eq(1L), eq(UserRole.ROLE_USER), any(UUID.class)))
                .thenReturn("access-token");
        when(jwtService.generateRefreshToken(eq(1L), eq(UserRole.ROLE_USER), any(UUID.class)))
                .thenReturn("refresh-token");

        TokenResponse response = authenticationService.login(request);

        assertEquals("access-token", response.accessToken());
        assertEquals("refresh-token", response.refreshToken());
        assertEquals("Bearer", response.tokenType());
        assertEquals(900L, response.expiresIn());
        ArgumentCaptor<RefreshTokenEntity> captor = ArgumentCaptor.forClass(RefreshTokenEntity.class);
        verify(refreshTokenRepository).save(captor.capture());
        RefreshTokenEntity savedToken = captor.getValue();
        assertEquals(1L, savedToken.getUserId());
        assertNotNull(savedToken.getTokenId());
        assertFalse(savedToken.isRevoked());
        assertTrue(savedToken.getExpiresAt().isAfter(LocalDateTime.now()));
    }

    @Test
    void login_unknownLogin_throwsException() {
        LoginRequest request = new LoginRequest("unknown", "password");
        when(userCredentialsRepository.findByLogin("unknown")).thenReturn(Optional.empty());

        assertThrows(BadCredentialsException.class, () -> authenticationService.login(request));

        verify(passwordEncoder, never()).matches(anyString(), anyString());
        verifyNoInteractions(jwtService);
        verify(refreshTokenRepository, never()).save(any());
    }

    @Test
    void login_wrongPassword_throwsException() {
        LoginRequest request = new LoginRequest("test-user", "wrong-password");

        when(userCredentialsRepository.findByLogin("test-user")).thenReturn(Optional.of(credentials));
        when(passwordEncoder.matches("wrong-password", "encoded-password"))
                .thenReturn(false);

        assertThrows(BadCredentialsException.class, () -> authenticationService.login(request));

        verifyNoInteractions(jwtService);
        verify(refreshTokenRepository, never()).save(any());
    }

    @Test
    void refresh_validToken_rotatesRefreshToken() {
        UUID oldTokenId = UUID.randomUUID();
        UUID newTokenId = UUID.randomUUID();
        RefreshTokenRequest request = new RefreshTokenRequest("old-refresh-token");
        JwtPayload payload = new JwtPayload(
                1L,
                UserRole.ROLE_USER,
                TokenType.REFRESH,
                oldTokenId,
                Instant.now().plus(Duration.ofDays(1))
        );

        when(jwtService.parseAndValidate("old-refresh-token", TokenType.REFRESH))
                .thenReturn(Optional.of(payload));
        when(refreshTokenRepository.revokeIfValid(eq(oldTokenId), eq(1L), any(LocalDateTime.class)))
                .thenReturn(1);
        when(userCredentialsRepository.findByUserId(1L)).thenReturn(Optional.of(credentials));
        when(jwtService.generateAccessToken(eq(1L), eq(UserRole.ROLE_USER), any(UUID.class)))
                .thenReturn("new-access-token");
        when(jwtService.generateRefreshToken(eq(1L), eq(UserRole.ROLE_USER), any(UUID.class)))
                .thenReturn("new-refresh-token");

        TokenResponse response = authenticationService.refresh(request);

        assertEquals("new-access-token", response.accessToken());
        assertEquals("new-refresh-token", response.refreshToken());
        assertEquals("Bearer", response.tokenType());
        assertEquals(900L, response.expiresIn());
        verify(refreshTokenRepository).revokeIfValid(eq(oldTokenId), eq(1L), any(LocalDateTime.class));
        ArgumentCaptor<RefreshTokenEntity> captor = ArgumentCaptor.forClass(RefreshTokenEntity.class);
        verify(refreshTokenRepository).save(captor.capture());
        RefreshTokenEntity savedToken = captor.getValue();
        assertEquals(1L, savedToken.getUserId());
        assertNotNull(savedToken.getTokenId());
        assertNotEquals(oldTokenId, savedToken.getTokenId());
        assertFalse(savedToken.isRevoked());
        verify(refreshTokenRevocationService, never()).revokeAllUserTokens(anyLong());
    }

    @Test
    void refresh_invalidToken_throwsException() {
        RefreshTokenRequest request = new RefreshTokenRequest("invalid-token");
        when(jwtService.parseAndValidate("invalid-token", TokenType.REFRESH)).thenReturn(Optional.empty());

        assertThrows(InvalidTokenException.class, () -> authenticationService.refresh(request));

        verifyNoInteractions(refreshTokenRepository);
        verifyNoInteractions(userCredentialsRepository);
        verifyNoInteractions(refreshTokenRevocationService);
    }

    @Test
    void refresh_alreadyRevokedToken_revokesAllUserTokens() {
        UUID tokenId = UUID.randomUUID();
        JwtPayload payload = new JwtPayload(
                1L,
                UserRole.ROLE_USER,
                TokenType.REFRESH,
                tokenId,
                Instant.now().plus(Duration.ofDays(1))
        );
        RefreshTokenEntity storedToken = new RefreshTokenEntity();
        storedToken.setUserId(1L);
        storedToken.setTokenId(tokenId);
        storedToken.setRevoked(true);
        storedToken.setExpiresAt(LocalDateTime.now().plusDays(1));

        when(jwtService.parseAndValidate("old-refresh-token", TokenType.REFRESH))
                .thenReturn(Optional.of(payload));
        when(refreshTokenRepository.revokeIfValid(eq(tokenId), eq(1L), any(LocalDateTime.class)))
                .thenReturn(0);
        when(refreshTokenRepository.findByTokenId(tokenId)).thenReturn(Optional.of(storedToken));

        assertThrows(
                InvalidTokenException.class,
                () -> authenticationService.refresh(new RefreshTokenRequest("old-refresh-token"))
        );

        verify(refreshTokenRevocationService).revokeAllUserTokens(1L);
        verify(refreshTokenRepository, never()).save(any());
        verifyNoInteractions(userCredentialsRepository);
    }

    @Test
    void refresh_tokenNotFoundAfterFailedRevocation_throwsException() {
        UUID tokenId = UUID.randomUUID();
        JwtPayload payload = new JwtPayload(
                1L,
                UserRole.ROLE_USER,
                TokenType.REFRESH,
                tokenId,
                Instant.now().plus(Duration.ofDays(1))
        );

        when(jwtService.parseAndValidate("old-refresh-token", TokenType.REFRESH))
                .thenReturn(Optional.of(payload));
        when(refreshTokenRepository.revokeIfValid(eq(tokenId), eq(1L), any(LocalDateTime.class)))
                .thenReturn(0);
        when(refreshTokenRepository.findByTokenId(tokenId)).thenReturn(Optional.empty());

        assertThrows(
                InvalidTokenException.class,
                () -> authenticationService.refresh(new RefreshTokenRequest("old-refresh-token"))
        );

        verify(refreshTokenRevocationService, never()).revokeAllUserTokens(anyLong());
        verify(refreshTokenRepository, never()).save(any());
    }

    @Test
    void refresh_credentialsNotFound_throwsException() {
        UUID tokenId = UUID.randomUUID();
        JwtPayload payload = new JwtPayload(
                1L,
                UserRole.ROLE_USER,
                TokenType.REFRESH,
                tokenId,
                Instant.now().plus(Duration.ofDays(1))
        );

        when(jwtService.parseAndValidate("old-refresh-token", TokenType.REFRESH))
                .thenReturn(Optional.of(payload));
        when(refreshTokenRepository.revokeIfValid(eq(tokenId), eq(1L), any(LocalDateTime.class)))
                .thenReturn(1);
        when(userCredentialsRepository.findByUserId(1L)).thenReturn(Optional.empty());

        assertThrows(
                InvalidTokenException.class,
                () -> authenticationService.refresh(new RefreshTokenRequest("old-refresh-token"))
        );

        verify(refreshTokenRepository, never()).save(any());
        verify(refreshTokenRevocationService, never()).revokeAllUserTokens(anyLong());
    }

    @Test
    void validateToken_validAccessToken_returnsValidResponse() {
        JwtPayload payload = new JwtPayload(
                1L,
                UserRole.ROLE_USER,
                TokenType.ACCESS,
                UUID.randomUUID(),
                Instant.now().plus(Duration.ofMinutes(15))
        );
        when(jwtService.parseAndValidate("access-token", TokenType.ACCESS)).thenReturn(Optional.of(payload));

        TokenValidationResponse response = authenticationService.validateToken("access-token");

        assertTrue(response.valid());
        assertEquals(1L, response.userId());
        assertEquals("ROLE_USER", response.role());
    }

    @Test
    void validateToken_invalidAccessToken_returnsInvalidResponse() {
        when(jwtService.parseAndValidate("invalid-token", TokenType.ACCESS)).thenReturn(Optional.empty());

        TokenValidationResponse response = authenticationService.validateToken("invalid-token");

        assertFalse(response.valid());
        assertNull(response.userId());
        assertNull(response.role());
    }

    @ParameterizedTest
    @MethodSource("invalidStoredRefreshTokens")
    void refresh_whenStoredTokenCannotBeRevoked_throwsInvalidTokenException(
            String token,
            Long storedUserId,
            boolean revoked,
            LocalDateTime expiresAt
    ) {
        UUID tokenId = UUID.randomUUID();
        JwtPayload payload = new JwtPayload(
                1L,
                UserRole.ROLE_USER,
                TokenType.REFRESH,
                tokenId,
                Instant.now().plus(Duration.ofDays(1))
        );
        RefreshTokenEntity storedToken = new RefreshTokenEntity();
        storedToken.setUserId(storedUserId);
        storedToken.setTokenId(tokenId);
        storedToken.setRevoked(revoked);
        storedToken.setExpiresAt(expiresAt);

        when(jwtService.parseAndValidate(token, TokenType.REFRESH)).thenReturn(Optional.of(payload));
        when(refreshTokenRepository.revokeIfValid(eq(tokenId), eq(1L), any(LocalDateTime.class)))
                .thenReturn(0);
        when(refreshTokenRepository.findByTokenId(tokenId)).thenReturn(Optional.of(storedToken));

        assertThrows(
                InvalidTokenException.class,
                () -> authenticationService.refresh(new RefreshTokenRequest(token))
        );

        verify(refreshTokenRepository).revokeIfValid(eq(tokenId), eq(1L), any(LocalDateTime.class));
        verify(refreshTokenRepository).findByTokenId(tokenId);
        verify(refreshTokenRevocationService, never()).revokeAllUserTokens(anyLong());
        verify(refreshTokenRepository, never()).save(any(RefreshTokenEntity.class));
        verifyNoInteractions(userCredentialsRepository);
    }

    private static Stream<Arguments> invalidStoredRefreshTokens() {
        return Stream.of(
                Arguments.of("expired-refresh-token", 1L, false, LocalDateTime.now().minusMinutes(1)),
                Arguments.of("foreign-refresh-token", 2L, false, LocalDateTime.now().plusDays(1)),
                Arguments.of("foreign-revoked-refresh-token", 2L, true, LocalDateTime.now().plusDays(1))
        );
    }
}