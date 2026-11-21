package mx.edu.itch.autenticacion.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/** DELETE /auth/dos-pasos: para apagarlo se pide la contrasena y un codigo (de la app o de respaldo). */
@Getter
@Setter
@NoArgsConstructor
public class DesactivarDosPasosRequestDTO {

    @NotBlank(message = "es obligatoria")
    @Size(max = 72, message = "maximo 72 caracteres")
    private String password;

    @NotBlank(message = "es obligatorio")
    @Size(max = 20, message = "maximo 20 caracteres")
    private String codigo;
}
