package mx.edu.itch.autenticacion.exception;

/**
 * Duplicado (username) o lo que responda 409 ms-usuarios (email repetido). GlobalExceptionHandler responde 409 CONFLICTO.
 */
public class ConflictoException extends RuntimeException {

    public ConflictoException(String message) {
        super(message);
    }
}
