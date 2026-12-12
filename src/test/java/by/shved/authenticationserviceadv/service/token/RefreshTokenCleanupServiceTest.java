package by.shved.authenticationserviceadv.service.token;

import by.shved.authenticationserviceadv.repository.RefreshTokenRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class RefreshTokenCleanupServiceTest {
    @Mock
    private RefreshTokenRepository refreshTokenRepository;
    @InjectMocks
    private RefreshTokenCleanupService refreshTokenCleanupService;

    @Test
    void deleteExpiredTokens_existingExpiredTokens_deletesTokens() {
        LocalDateTime beforeCall = LocalDateTime.now();
        when(refreshTokenRepository.deleteExpiredTokens(any(LocalDateTime.class))).thenReturn(3);

        refreshTokenCleanupService.deleteExpiredTokens();

        LocalDateTime afterCall = LocalDateTime.now();
        ArgumentCaptor<LocalDateTime> captor = ArgumentCaptor.forClass(LocalDateTime.class);
        verify(refreshTokenRepository).deleteExpiredTokens(captor.capture());
        LocalDateTime passedTime = captor.getValue();
        assertFalse(passedTime.isBefore(beforeCall));
        assertFalse(passedTime.isAfter(afterCall));
    }

    @Test
    void deleteExpiredTokens_noExpiredTokens_completesSuccessfully() {
        when(refreshTokenRepository.deleteExpiredTokens(any(LocalDateTime.class))).thenReturn(0);

        refreshTokenCleanupService.deleteExpiredTokens();

        verify(refreshTokenRepository).deleteExpiredTokens(any(LocalDateTime.class));
    }
}