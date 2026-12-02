package mx.edu.itch.autenticacion.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * Lo que responde ms-usuarios (su UsuarioResponseDTO). Solo se leen los campos que usa este servicio;
 * si ms-usuarios agrega campos nuevos, se ignoran y no se rompe nada.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
@Getter
@Setter
@NoArgsConstructor
public class UsuarioRemotoResponseDTO {

    private Long id;
    private String email;
    // Para verificar la credencial (QR de identidad)
    private String nombre;
    private String apellidos;
    private String numeroControl;
    private String rfc;
    private String fotografiaUrl;
    private String tipoUsuario;
    private String estado;
    /** false: no ha confirmado su correo y no puede iniciar sesion. null (ms-usuarios viejo) = se toma como verificado. */
    private Boolean emailVerificado;

    /** true si el perfil es el SUPER ADMINISTRADOR (ms-usuarios). */
    private Boolean superAdministrador;
    /** Solo al crear: si ms-usuarios mando o no el correo de bienvenida. */
    private String avisoCorreo;
}
