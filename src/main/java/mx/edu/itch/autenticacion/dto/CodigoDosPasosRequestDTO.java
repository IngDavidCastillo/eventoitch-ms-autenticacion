package mx.edu.itch.autenticacion.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/** Activar el 2FA o pedir otros codigos de respaldo: el codigo de 6 digitos que muestra la app. */
@Getter
@Setter
@NoArgsConstructor
public class CodigoDosPasosRequestDTO {

    @NotBlank(message = "es obligatorio")
    @Size(max = 20, message = "maximo 20 caracteres")
    private String codigo;
}
