package by.shved.authenticationserviceadv.service.impl;

import by.shved.authenticationserviceadv.dto.credentials.UserCredentialsRequest;
import by.shved.authenticationserviceadv.entity.UserCredentialsEntity;
import by.shved.authenticationserviceadv.entity.UserRole;
import by.shved.authenticationserviceadv.exception.DuplicateResourceException;
import by.shved.authenticationserviceadv.repository.UserCredentialsRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class UserCredentialsServiceImplTest {
    @Mock
    private UserCredentialsRepository userCredentialsRepository;
    @Mock
    private PasswordEncoder passwordEncoder;
    @InjectMocks
    private UserCredentialsServiceImpl userCredentialsService;
    private UserCredentialsRequest request;

    @BeforeEach
    void setUp() {
        request = new UserCredentialsRequest(1L, "test-user", "password123");
    }

    @Test
    void saveCredentials_validRequest_savesCredentials() {
        when(userCredentialsRepository.existsByLogin("test-user")).thenReturn(false);
        when(userCredentialsRepository.existsByUserId(1L)).thenReturn(false);
        when(passwordEncoder.encode("password123")).thenReturn("encoded-password");

        userCredentialsService.saveCredentials(request);

        ArgumentCaptor<UserCredentialsEntity> captor = ArgumentCaptor.forClass(UserCredentialsEntity.class);
        verify(userCredentialsRepository).save(captor.capture());
        UserCredentialsEntity savedCredentials = captor.getValue();
        assertEquals(1L, savedCredentials.getUserId());
        assertEquals("test-user", savedCredentials.getLogin());
        assertEquals("encoded-password", savedCredentials.getPasswordHash());
        assertEquals(UserRole.ROLE_USER, savedCredentials.getRole());
        verify(userCredentialsRepository).existsByLogin("test-user");
        verify(userCredentialsRepository).existsByUserId(1L);
        verify(passwordEncoder).encode("password123");
    }

    @Test
    void saveCredentials_existingLogin_throwsException() {
        when(userCredentialsRepository.existsByLogin("test-user")).thenReturn(true);

        assertThrows(DuplicateResourceException.class, () -> userCredentialsService.saveCredentials(request));

        verify(userCredentialsRepository, never()).existsByUserId(anyLong());
        verify(userCredentialsRepository, never()).save(any());
        verifyNoInteractions(passwordEncoder);
    }

    @Test
    void saveCredentials_existingUserId_throwsException() {
        when(userCredentialsRepository.existsByLogin("test-user")).thenReturn(false);
        when(userCredentialsRepository.existsByUserId(1L)).thenReturn(true);

        assertThrows(DuplicateResourceException.class, () -> userCredentialsService.saveCredentials(request));

        verify(passwordEncoder, never()).encode(anyString());
        verify(userCredentialsRepository, never()).save(any());
    }
}