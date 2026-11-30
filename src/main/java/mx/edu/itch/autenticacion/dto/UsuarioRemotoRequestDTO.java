package mx.edu.itch.autenticacion.dto;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/** Lo que se manda a POST /api/v1/usuarios de ms-usuarios (su UsuarioRequestDTO). */
@Getter
@Setter
@NoArgsConstructor
public class UsuarioRemotoRequestDTO {

    private String nombre;
    private String apellidos;
    private String numeroControl;
    private String rfc;
    private String email;
    private String telefono;
    private String fotografiaUrl;
    private String tipoUsuario;
    /** true: la cuenta nace con el correo verificado (la crea un ADMINISTRADOR); null/false: ms-usuarios manda el codigo. */
    private Boolean emailVerificado;

    /** Solo lo manda el sistema al arrancar para crear el SUPER ADMINISTRADOR. */
    private Boolean superAdministrador;
}
