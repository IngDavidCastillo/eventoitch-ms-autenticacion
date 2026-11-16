package mx.edu.itch.autenticacion.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import mx.edu.itch.autenticacion.entity.Rol;

/**
 * Datos de POST /auth/registro y /auth/admin/registro: el perfil (va a ms-usuarios) mas la contrasena.
 * El username no se pide: sale del numeroControl, RFC o email segun el tipo (contrato, seccion 8).
 * Las reglas del perfil (formato de telefono, documento segun el tipo, email repetido)
 * las revisa ms-usuarios y aqui se reenvia su respuesta.
 */
@Getter
@Setter
@NoArgsConstructor
public class RegistroRequestDTO {

    @NotBlank(message = "es obligatorio")
    private String nombre;

    @NotBlank(message = "es obligatorio")
    private String apellidos;

    private String numeroControl;

    private String rfc;

    @NotBlank(message = "es obligatorio")
    @Email(message = "formato invalido")
    private String email;

    private String telefono;

    private String fotografiaUrl;

    @NotNull(message = "es obligatorio")
    private Rol tipoUsuario;

    /** BCrypt solo usa los primeros 72 bytes, por eso el maximo. Obligatoria en el registro publico; si un ADMINISTRADOR
     * la deja vacia (null), el sistema genera una temporal y la manda por correo. */
    @Size(min = 8, max = 72, message = "debe tener de 8 a 72 caracteres")
    private String password;
}
