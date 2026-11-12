package mx.edu.itch.autenticacion.exception;

/**
 * ms-usuarios no respondio o respondio algo inesperado. GlobalExceptionHandler responde 503 SERVICIO_NO_DISPONIBLE.
 */
public class ServicioNoDisponibleException extends RuntimeException {

    public ServicioNoDisponibleException(String message, Throwable causa) {
        super(message, causa);
    }
}
