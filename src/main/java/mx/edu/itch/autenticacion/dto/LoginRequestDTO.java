package mx.edu.itch.autenticacion.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Getter
@Setter
@NoArgsConstructor
public class LoginRequestDTO {

    @NotBlank(message = "es obligatorio")
    private String username;

    @NotBlank(message = "es obligatorio")
    private String password;
}
