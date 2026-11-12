package mx.edu.itch.autenticacion.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/** PUT /auth/password */
@Getter
@Setter
@NoArgsConstructor
public class PasswordRequestDTO {

    @NotBlank(message = "es obligatorio")
    private String passwordActual;

    @NotBlank(message = "es obligatorio")
    @Size(min = 8, max = 72, message = "debe tener de 8 a 72 caracteres")
    private String passwordNueva;
}
