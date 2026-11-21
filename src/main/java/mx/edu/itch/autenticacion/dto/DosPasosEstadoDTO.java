package mx.edu.itch.autenticacion.dto;

/**
 * GET /auth/dos-pasos: si esta activo, si el rol lo tiene obligatorio y cuantos codigos de respaldo le quedan.
 * sesionConDosPasos: si el token de esta peticion entro con el codigo (si no, hay que volver a iniciar sesion
 * para usar lo que pide el 2FA).
 */
public record DosPasosEstadoDTO(boolean activo, boolean obligatorio, long codigosRestantes, boolean sesionConDosPasos) {
}
