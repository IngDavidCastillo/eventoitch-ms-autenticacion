package mx.edu.itch.autenticacion.dto;

import java.time.LocalDateTime;
import java.util.Map;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Size;

/**
 * DTOs de las llaves de acceso (passkeys), contrato seccion 8. Van juntos porque son chicos y solo los usa
 * LlaveAccesoService.
 */
public final class LlaveAccesoDTOs {

    private LlaveAccesoDTOs() {
    }

    /** POST /auth/llaves/opciones: se pide la contrasena otra vez para poder crear una llave. */
    public record CrearOpcionesRequestDTO(@NotBlank(message = "Escribe tu contrasena") String password) {
    }

    /**
     * Respuesta de /opciones: solicitud identifica la ceremonia (vence en 5 min) y publicKey son las opciones
     * que el front le pasa al navegador (navigator.credentials.create / get).
     */
    public record OpcionesResponseDTO(String solicitud, Map<String, Object> publicKey) {
    }

    /** POST /auth/llaves: lo que respondio el navegador al crear la llave y un nombre opcional. */
    public record CrearLlaveRequestDTO(@NotBlank String solicitud, @NotEmpty Map<String, Object> credencial,
            @Size(max = 80, message = "El nombre puede tener hasta 80 caracteres") String nombre) {
    }

    /** POST /auth/login/llave: lo que respondio el navegador al firmar con la llave. */
    public record LoginLlaveRequestDTO(@NotBlank String solicitud, @NotEmpty Map<String, Object> credencial) {
    }

    /** GET /auth/llaves: una llave de la cuenta (nunca la llave publica, no hace falta en el front). */
    public record LlaveAccesoResponseDTO(Long id, String nombre, LocalDateTime fechaCreacion,
            LocalDateTime ultimoUso) {
    }
}
