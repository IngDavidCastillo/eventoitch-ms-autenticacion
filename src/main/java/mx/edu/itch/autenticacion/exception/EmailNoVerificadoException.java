package mx.edu.itch.autenticacion.exception;

/**
 * La contrasena es correcta pero la persona no ha confirmado su correo con el codigo (contrato, seccion 8,
 * "Correo sin verificar"). GlobalExceptionHandler responde 403 EMAIL_NO_VERIFICADO.
 */
public class EmailNoVerificadoException extends RuntimeException {

    public EmailNoVerificadoException(String message) {
        super(message);
    }
}
