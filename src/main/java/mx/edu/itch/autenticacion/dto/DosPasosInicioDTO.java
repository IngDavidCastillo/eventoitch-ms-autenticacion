package mx.edu.itch.autenticacion.dto;

/**
 * POST /auth/dos-pasos/iniciar: el secreto en base32 (por si no se puede escanear) y la direccion otpauth://
 * que el front convierte en codigo QR en el navegador. Todavia no queda activo: falta "activar" con un codigo.
 */
public record DosPasosInicioDTO(String secreto, String otpauthUrl) {
}
