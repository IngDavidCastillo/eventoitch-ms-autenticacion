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

    /**
     * Solo cuando un ADMINISTRADOR crea una cuenta sin escribir contrasena: true si el correo con el usuario y la
     * contrasena temporal llego a ms-notificaciones.
     */
    @Setter
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private Boolean credencialesEnviadas;

    /**
     * Solo si credencialesEnviadas es false: la contrasena temporal generada, para que el administrador se la de
     * en persona. Nunca aparece en otra respuesta ni se guarda en claro.
     */
    @Setter
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private String passwordTemporal;

    /** Solo en el registro publico: true = no hay token hasta que confirme su correo con el codigo. */
    @Setter
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private Boolean requiereVerificarEmail;

    /** Solo con requiereVerificarEmail: a donde se mando el codigo, enmascarado (a***@chilpancingo.tecnm.mx). */
    @Setter
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private String emailEnmascarado;

    /** true si esta sesion entro con el codigo de la verificacion en dos pasos (igual que el claim dosPasos). */
    @Setter
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private Boolean dosPasos;

    /** true si su rol tiene el 2FA obligatorio y todavia no lo activa: el front lo lleva a activarlo. */
    @Setter
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private Boolean requiereActivarDosPasos;

    /** Solo con requiereVerificarEmail: que sigue, para mostrarlo tal cual. */
    @Setter
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private String message;

    public AuthResponseDTO(String token, String tipo, long expiraEnSegundos, Long usuarioId, Rol rol) {
        this.token = token;
        this.tipo = tipo;
        this.expiraEnSegundos = expiraEnSegundos;
        this.usuarioId = usuarioId;
        this.rol = rol;
    }
}
