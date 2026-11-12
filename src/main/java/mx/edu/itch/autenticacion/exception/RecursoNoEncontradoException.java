package mx.edu.itch.autenticacion.exception;

/**
 * No existe la credencial o el perfil buscado. GlobalExceptionHandler responde 404 NO_ENCONTRADO.
 */
public class RecursoNoEncontradoException extends RuntimeException {

    public RecursoNoEncontradoException(String message) {
        super(message);
    }
}
