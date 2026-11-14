package mx.edu.itch.autenticacion.exception;

/**
 * Demasiados intentos de login fallidos: la cuenta esta bloqueada unos minutos.
 * GlobalExceptionHandler responde 429 CUENTA_BLOQUEADA (contrato, seccion 4).
 */
public class CuentaBloqueadaException extends RuntimeException {

    public CuentaBloqueadaException(String message) {
        super(message);
    }
}
