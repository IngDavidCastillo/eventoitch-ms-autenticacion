package mx.edu.itch.autenticacion.dto;

/**
 * Respuesta 202 de POST /auth/login (y de /password/temporal) cuando la cuenta tiene la verificacion en dos pasos.
 * No trae token: hay que mandar el desafio y el codigo de la app a POST /auth/login/dos-pasos (vence en 5 min).
 */
public record DosPasosPendienteDTO(boolean requiereDosPasos, String desafio, String message) {
}
