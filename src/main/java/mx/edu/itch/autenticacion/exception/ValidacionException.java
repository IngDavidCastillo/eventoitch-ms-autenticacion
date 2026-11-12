package mx.edu.itch.autenticacion.exception;

import java.util.List;

import lombok.Getter;

/**
 * Datos que no cumplen una regla (por ejemplo, la contrasena actual no coincide).
 * Tambien se usa para reenviar el 400 de ms-usuarios con sus detalles.
 * GlobalExceptionHandler responde 400 VALIDACION.
 */
@Getter
public class ValidacionException extends RuntimeException {

    private final List<String> detalles;

    public ValidacionException(String message) {
        this(message, List.of());
    }

    public ValidacionException(String message, List<String> detalles) {
        super(message);
        this.detalles = detalles == null ? List.of() : detalles;
    }
}
