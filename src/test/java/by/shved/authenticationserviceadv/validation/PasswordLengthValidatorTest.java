package by.shved.authenticationserviceadv.validation;

import jakarta.validation.ConstraintValidatorContext;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

@ExtendWith(MockitoExtension.class)
class PasswordLengthValidatorTest {
    @Mock
    private ConstraintValidatorContext context;
    @InjectMocks
    private PasswordLengthValidator validator;

    @Test
    void isValid_whenPasswordIsNull_returnsTrue() {
        assertTrue(validator.isValid(null, context));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            "   ",
            "\t\n"
    })
    void isValid_whenPasswordIsBlank_returnsTrue(String blankPassword) {
        assertTrue(validator.isValid(blankPassword, context));
    }

    static Stream<String> validPasswords() {
        return Stream.of(
                "a".repeat(8), // ascii chars
                "a".repeat(72), // ascii chars
                "а".repeat(36), // cyrillic chars
                "Pass1234Пароль" // mix
        );
    }

    @ParameterizedTest
    @MethodSource("validPasswords")
    void isValid_whenPasswordLengthAndBytesAreWithinLimits_returnsTrue(String password) {
        assertTrue(validator.isValid(password, context));
    }

    static Stream<String> invalidPasswords() {
        return Stream.of(
                "a".repeat(7),  // ascii
                "а".repeat(7),  // cyrillic
                "a".repeat(73),  // ascii
                "а".repeat(37),  // cyrillic
                "а".repeat(36) + "1"  // cyrillic + ascii
        );
    }

    @ParameterizedTest
    @MethodSource("invalidPasswords")
    void isValid_whenPasswordIsTooShortOrExceedsMaxBytes_returnsFalse(String password) {
        assertFalse(validator.isValid(password, context));
    }
}