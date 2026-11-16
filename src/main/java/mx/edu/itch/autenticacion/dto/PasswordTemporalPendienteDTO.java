package mx.edu.itch.autenticacion.dto;

/**
 * Respuesta 202 de POST /auth/login cuando la contrasena es temporal (la restablecio un ADMINISTRADOR).
 * No trae token: hay que llamar a POST /auth/password/temporal con la temporal y la nueva.
 */
public record PasswordTemporalPendienteDTO(boolean requiereCambioPassword, String message) {
}
