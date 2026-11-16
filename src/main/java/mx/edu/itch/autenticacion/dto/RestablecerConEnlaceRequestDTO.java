package mx.edu.itch.autenticacion.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * POST /auth/password/restablecer (publico): el token que llego por correo (cuando un ADMINISTRADOR pidio
 * restablecer la contrasena) y la contrasena nueva.
 */
@Getter
@Setter
@NoArgsConstructor
public class RestablecerConEnlaceRequestDTO {

    @NotBlank(message = "es obligatorio")
    @Size(max = 100, message = "no es valido")
    private String token;

    @NotBlank(message = "es obligatoria")
    @Size(min = 8, max = 72, message = "debe tener de 8 a 72 caracteres")
    private String passwordNueva;
}
