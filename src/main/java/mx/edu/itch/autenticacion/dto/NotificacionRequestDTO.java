package mx.edu.itch.autenticacion.dto;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;

/**
 * Lo que se manda a POST /api/notificaciones de ms-notificaciones (servicio de una companera).
 * Ella saca el email del usuario con GET /api/v1/usuarios/{id} de ms-usuarios.
 * Mismo formato que usa ms-usuarios para el correo de bienvenida.
 */
@Getter
@NoArgsConstructor
@AllArgsConstructor
public class NotificacionRequestDTO {

    private Long usuarioId;
    private String titulo;
    private String mensaje;
    private String tipoNotificacion;
}
