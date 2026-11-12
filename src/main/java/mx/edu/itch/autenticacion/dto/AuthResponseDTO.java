package mx.edu.itch.autenticacion.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonPropertyOrder;

import lombok.Getter;
import lombok.Setter;
import mx.edu.itch.autenticacion.entity.Rol;

/** Respuesta de registro y login (contrato, seccion 8). */
@JsonPropertyOrder({ "token", "tipo", "expiraEnSegundos", "usuarioId", "rol", "avisoCorreo" })
@Getter
public class AuthResponseDTO {

    private String token;
    private String tipo;
    private long expiraEnSegundos;
    private Long usuarioId;
    private Rol rol;

    /** Solo en el registro: si se mando o no el correo de bienvenida. En el login no aparece. */
    @Setter
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private String avisoCorreo;

    public AuthResponseDTO(String token, String tipo, long expiraEnSegundos, Long usuarioId, Rol rol) {
        this.token = token;
        this.tipo = tipo;
        this.expiraEnSegundos = expiraEnSegundos;
        this.usuarioId = usuarioId;
        this.rol = rol;
    }
}
