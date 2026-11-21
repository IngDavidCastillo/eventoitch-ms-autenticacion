package mx.edu.itch.autenticacion.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/** POST /auth/login/dos-pasos: el desafio que dio el login y el codigo de la app (6 digitos) o uno de respaldo. */
@Getter
@Setter
@NoArgsConstructor
public class LoginDosPasosRequestDTO {

    @NotBlank(message = "es obligatorio")
    @Size(max = 100, message = "maximo 100 caracteres")
    private String desafio;

    @NotBlank(message = "es obligatorio")
    @Size(max = 20, message = "maximo 20 caracteres")
    private String codigo;
}
