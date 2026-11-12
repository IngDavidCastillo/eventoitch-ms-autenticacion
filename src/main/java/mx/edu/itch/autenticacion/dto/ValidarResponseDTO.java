package mx.edu.itch.autenticacion.dto;

import java.time.LocalDateTime;

import com.fasterxml.jackson.annotation.JsonFormat;
import com.fasterxml.jackson.annotation.JsonPropertyOrder;

import lombok.AllArgsConstructor;
import lombok.Getter;

/**
 * Respuesta de GET /auth/validar. ultimaActividad es ahora (validar cuenta como uso del token)
 * e inactivaEn es cuando se cerrara la sesion si el token no se vuelve a usar.
 */
@JsonPropertyOrder({ "valido", "usuarioId", "username", "rol", "ultimaActividad", "inactivaEn" })
@Getter
@AllArgsConstructor
public class ValidarResponseDTO {

    private boolean valido;
    private Long usuarioId;
    private String username;
    private String rol;

    @JsonFormat(pattern = "yyyy-MM-dd'T'HH:mm:ss")
    private LocalDateTime ultimaActividad;

    @JsonFormat(pattern = "yyyy-MM-dd'T'HH:mm:ss")
    private LocalDateTime inactivaEn;
}
