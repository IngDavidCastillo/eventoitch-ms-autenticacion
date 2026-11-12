package mx.edu.itch.autenticacion.exception;

/**
 * Usuario o contrasena incorrectos, o la sesion ya se cerro. GlobalExceptionHandler responde 401 NO_AUTENTICADO.
 */
public class NoAutenticadoException extends RuntimeException {

    public NoAutenticadoException(String message) {
        super(message);
    }
}
