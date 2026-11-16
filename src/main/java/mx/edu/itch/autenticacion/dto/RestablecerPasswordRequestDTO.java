package mx.edu.itch.autenticacion.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * PUT /auth/admin/usuarios/{usuarioId}/password: un ADMINISTRADOR le pone una contrasena nueva a otra cuenta.
 * No pide la actual (la persona la olvido); por eso solo lo puede hacer un ADMINISTRADOR.
 */
@Getter
@Setter
@NoArgsConstructor
public class RestablecerPasswordRequestDTO {

    @NotBlank(message = "es obligatorio")
    @Size(min = 8, max = 72, message = "debe tener de 8 a 72 caracteres")
    private String passwordNueva;
}
