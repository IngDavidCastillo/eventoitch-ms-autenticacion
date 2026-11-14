package mx.edu.itch.autenticacion.dto;

import java.time.LocalDateTime;

import mx.edu.itch.autenticacion.entity.ResultadoAcceso;

/**
 * Un renglon de GET /auth/accesos ("Actividad reciente" en Mi perfil).
 * dispositivo es el navegador ya legible ("Chrome en Windows").
 */
public record AccesoResponseDTO(LocalDateTime fecha, ResultadoAcceso resultado, String ip, String navegador,
        String dispositivo) {
}
