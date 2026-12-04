package by.shved.authenticationserviceadv.service.token;

import by.shved.authenticationserviceadv.repository.RefreshTokenRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class RefreshTokenRevocationServiceTest {
    @Mock
    private RefreshTokenRepository refreshTokenRepository;
    @InjectMocks
    private RefreshTokenRevocationService refreshTokenRevocationService;

    @Test
    void revokeAllUserTokens_existingTokens_revokesTokens() {
        when(refreshTokenRepository.revokeAllActiveTokensByUserId(1L)).thenReturn(3);

        refreshTokenRevocationService.revokeAllUserTokens(1L);

        verify(refreshTokenRepository).revokeAllActiveTokensByUserId(1L);
    }

    @Test
    void revokeAllUserTokens_noActiveTokens_completesSuccessfully() {
        when(refreshTokenRepository.revokeAllActiveTokensByUserId(1L)).thenReturn(0);

        refreshTokenRevocationService.revokeAllUserTokens(1L);

        verify(refreshTokenRepository).revokeAllActiveTokensByUserId(1L);
    }
}