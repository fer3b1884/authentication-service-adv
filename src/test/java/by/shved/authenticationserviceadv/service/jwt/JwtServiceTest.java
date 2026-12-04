package by.shved.authenticationserviceadv.service.jwt;

import by.shved.authenticationserviceadv.config.property.JwtProperties;
import by.shved.authenticationserviceadv.entity.TokenType;
import by.shved.authenticationserviceadv.entity.UserRole;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class JwtServiceTest {
    private static final String SECRET = Base64.getEncoder().encodeToString(
            "0123456789abcdef0123456789abcdef".getBytes()
    );
    private JwtService jwtService;
    private SecretKey signingKey;

    @BeforeEach
    void setUp() {
        JwtProperties properties = new JwtProperties(SECRET, Duration.ofMinutes(15), Duration.ofDays(7));
        jwtService = new JwtService(properties);
        signingKey = Keys.hmacShaKeyFor(Decoders.BASE64.decode(SECRET));
    }

    @Test
    void generateAccessToken_validData_returnsValidPayload() {
        UUID tokenId = UUID.randomUUID();
        String token = jwtService.generateAccessToken(1L, UserRole.ROLE_USER, tokenId);

        JwtPayload payload = jwtService
                .parseAndValidate(token, TokenType.ACCESS)
                .orElseThrow();

        assertEquals(1L, payload.userId());
        assertEquals(UserRole.ROLE_USER, payload.role());
        assertEquals(TokenType.ACCESS, payload.tokenType());
        assertEquals(tokenId, payload.tokenId());
        assertTrue(payload.expiresAt().isAfter(Instant.now()));
    }

    @Test
    void generateRefreshToken_validData_returnsValidPayload() {
        UUID tokenId = UUID.randomUUID();
        String token = jwtService.generateRefreshToken(1L, UserRole.ROLE_USER, tokenId);

        JwtPayload payload = jwtService
                .parseAndValidate(token, TokenType.REFRESH)
                .orElseThrow();

        assertEquals(1L, payload.userId());
        assertEquals(UserRole.ROLE_USER, payload.role());
        assertEquals(TokenType.REFRESH, payload.tokenType());
        assertEquals(tokenId, payload.tokenId());
    }

    @Test
    void parseAndValidate_accessTokenAsRefresh_returnsEmpty() {
        String token = jwtService.generateAccessToken(1L, UserRole.ROLE_USER, UUID.randomUUID());

        assertTrue(jwtService.parseAndValidate(token, TokenType.REFRESH).isEmpty());
    }

    @Test
    void parseAndValidate_refreshTokenAsAccess_returnsEmpty() {
        String token = jwtService.generateRefreshToken(1L, UserRole.ROLE_USER, UUID.randomUUID());

        assertTrue(jwtService.parseAndValidate(token, TokenType.ACCESS).isEmpty());
    }

    @Test
    void parseAndValidate_invalidToken_returnsEmpty() {
        assertTrue(jwtService.parseAndValidate("invalid-token", TokenType.ACCESS).isEmpty());
    }

    @Test
    void parseAndValidate_tokenSignedWithAnotherKey_returnsEmpty() {
        SecretKey anotherKey = Keys.hmacShaKeyFor("abcdef0123456789abcdef0123456789".getBytes());

        String token = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject("1")
                .claim("role", UserRole.ROLE_USER.name())
                .claim("tokenType", TokenType.ACCESS.name())
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(60)))
                .signWith(anotherKey)
                .compact();

        assertTrue(jwtService.parseAndValidate(token, TokenType.ACCESS).isEmpty());
    }

    @Test
    void parseAndValidate_expiredToken_returnsEmpty() {
        String token = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject("1")
                .claim("role", UserRole.ROLE_USER.name())
                .claim("tokenType", TokenType.ACCESS.name())
                .issuedAt(Date.from(Instant.now().minusSeconds(120)))
                .expiration(Date.from(Instant.now().minusSeconds(60)))
                .signWith(signingKey)
                .compact();

        assertTrue(jwtService.parseAndValidate(token, TokenType.ACCESS).isEmpty());
    }

    @Test
    void parseAndValidate_tokenWithoutRequiredClaims_returnsEmpty() {
        String token = Jwts.builder()
                .subject("1")
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(60)))
                .signWith(signingKey)
                .compact();

        assertTrue(jwtService.parseAndValidate(token, TokenType.ACCESS).isEmpty());
    }

    @Test
    void parseAndValidate_nullToken_returnsEmpty() {
        assertTrue(jwtService.parseAndValidate(null, TokenType.ACCESS).isEmpty());
    }

    @Test
    void parseAndValidate_blankToken_returnsEmpty() {
        assertTrue(jwtService.parseAndValidate(" ", TokenType.ACCESS).isEmpty());
    }

    @Test
    void parseAndValidate_nullExpectedType_returnsEmpty() {
        String token = jwtService.generateAccessToken(1L, UserRole.ROLE_USER, UUID.randomUUID());

        assertTrue(jwtService.parseAndValidate(token, null).isEmpty());
    }
}