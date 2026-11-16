package mx.edu.itch.autenticacion.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * POST /auth/password/temporal: quien inicio sesion con una contrasena temporal (la puso un ADMINISTRADOR)
 * manda su usuario, la temporal y la nueva. Si todo esta bien, responde el token como un login normal.
 */
@Getter
@Setter
@NoArgsConstructor
public class PasswordTemporalRequestDTO {

    @NotBlank(message = "es obligatorio")
    private String username;

    @NotBlank(message = "es obligatoria")
    private String passwordActual;

    @NotBlank(message = "es obligatoria")
    @Size(min = 8, max = 72, message = "debe tener de 8 a 72 caracteres")
    private String passwordNueva;
}
