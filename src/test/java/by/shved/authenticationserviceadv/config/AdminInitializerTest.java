package by.shved.authenticationserviceadv.config;

import by.shved.authenticationserviceadv.config.property.AdminProperties;
import by.shved.authenticationserviceadv.entity.UserCredentialsEntity;
import by.shved.authenticationserviceadv.entity.UserRole;
import by.shved.authenticationserviceadv.repository.UserCredentialsRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.boot.ApplicationArguments;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AdminInitializerTest {
    private static final Long ADMIN_ID = 1L;
    private static final String ADMIN_LOGIN = "admin";
    private static final String ADMIN_PASSWORD = "admin-password";
    private static final String ENCODED_PASSWORD = "encoded-password";

    @Mock
    private UserCredentialsRepository repository;
    @Mock
    private PasswordEncoder passwordEncoder;
    @Mock
    private ApplicationArguments applicationArguments;

    private AdminInitializer adminInitializer;

    @BeforeEach
    void setUp() {
        AdminProperties adminProperties = new AdminProperties(
                ADMIN_ID,
                ADMIN_LOGIN,
                ADMIN_PASSWORD
        );
        adminInitializer = new AdminInitializer(
                repository,
                passwordEncoder,
                adminProperties
        );
    }

    @Test
    void run_whenAdminDoesNotExist_createsAdmin() {
        when(repository.findByLogin(ADMIN_LOGIN)).thenReturn(Optional.empty());
        when(repository.existsByUserId(ADMIN_ID)).thenReturn(false);
        when(passwordEncoder.encode(ADMIN_PASSWORD)).thenReturn(ENCODED_PASSWORD);

        adminInitializer.run(applicationArguments);

        ArgumentCaptor<UserCredentialsEntity> captor = ArgumentCaptor.forClass(UserCredentialsEntity.class);
        verify(repository).save(captor.capture());
        UserCredentialsEntity createdAdmin = captor.getValue();
        assertEquals(ADMIN_ID, createdAdmin.getUserId());
        assertEquals(ADMIN_LOGIN, createdAdmin.getLogin());
        assertEquals(ENCODED_PASSWORD, createdAdmin.getPasswordHash());
        assertEquals(UserRole.ROLE_ADMIN, createdAdmin.getRole());
        verify(repository).findByLogin(ADMIN_LOGIN);
        verify(repository).existsByUserId(ADMIN_ID);
        verify(passwordEncoder).encode(ADMIN_PASSWORD);
        verifyNoMoreInteractions(repository, passwordEncoder);
    }

    @Test
    void run_whenAdminAlreadyExists_doesNotCreateAnotherAdmin() {
        UserCredentialsEntity existingAdmin = new UserCredentialsEntity();
        existingAdmin.setUserId(ADMIN_ID);
        existingAdmin.setLogin(ADMIN_LOGIN);
        existingAdmin.setRole(UserRole.ROLE_ADMIN);
        when(repository.findByLogin(ADMIN_LOGIN)).thenReturn(Optional.of(existingAdmin));

        assertDoesNotThrow(() -> adminInitializer.run(applicationArguments));

        verify(repository).findByLogin(ADMIN_LOGIN);
        verify(repository, never()).existsByUserId(anyLong());
        verify(repository, never()).save(any());
        verifyNoMoreInteractions(repository);
        verifyNoInteractions(passwordEncoder);
    }

    @Test
    void run_whenLoginBelongsToAnotherUser_throwsException() {
        UserCredentialsEntity existingUser = new UserCredentialsEntity();
        existingUser.setUserId(2L);
        existingUser.setLogin(ADMIN_LOGIN);
        existingUser.setRole(UserRole.ROLE_USER);
        when(repository.findByLogin(ADMIN_LOGIN)).thenReturn(Optional.of(existingUser));

        assertThrows(IllegalStateException.class, () -> adminInitializer.run(applicationArguments));

        verify(repository).findByLogin(ADMIN_LOGIN);
        verify(repository, never()).existsByUserId(anyLong());
        verify(repository, never()).save(any());
        verifyNoMoreInteractions(repository);
        verifyNoInteractions(passwordEncoder);
    }

    @Test
    void run_whenAdminLoginBelongsToDifferentUserId_throwsException() {
        UserCredentialsEntity existingUser = new UserCredentialsEntity();
        existingUser.setUserId(2L);
        existingUser.setLogin(ADMIN_LOGIN);
        existingUser.setRole(UserRole.ROLE_ADMIN);
        when(repository.findByLogin(ADMIN_LOGIN)).thenReturn(Optional.of(existingUser));

        assertThrows(IllegalStateException.class, () -> adminInitializer.run(applicationArguments));

        verify(repository).findByLogin(ADMIN_LOGIN);
        verify(repository, never()).existsByUserId(anyLong());
        verify(repository, never()).save(any());
        verifyNoMoreInteractions(repository);
        verifyNoInteractions(passwordEncoder);
    }

    @Test
    void run_whenAdminUserIdIsAlreadyAssigned_throwsException() {
        when(repository.findByLogin(ADMIN_LOGIN)).thenReturn(Optional.empty());
        when(repository.existsByUserId(ADMIN_ID)).thenReturn(true);

        assertThrows(IllegalStateException.class, () -> adminInitializer.run(applicationArguments));

        verify(repository).findByLogin(ADMIN_LOGIN);
        verify(repository).existsByUserId(ADMIN_ID);
        verify(repository, never()).save(any());
        verifyNoMoreInteractions(repository);
        verifyNoInteractions(passwordEncoder);
    }
}