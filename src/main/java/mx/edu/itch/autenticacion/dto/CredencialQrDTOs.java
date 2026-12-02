package mx.edu.itch.autenticacion.dto;

/** DTOs del QR de identidad de la credencial digital. */
public final class CredencialQrDTOs {

    private CredencialQrDTOs() {
    }

    /** El codigo fijo que va dentro del QR. */
    public record CodigoQrDTO(String codigo) {
    }

    /** Cuerpo de POST /credencial/verificar. */
    public record VerificarQrRequestDTO(String codigo) {
    }

    /** Datos publicos de la persona (sin correo ni nada privado). */
    public record PersonaQrDTO(Long id, String nombre, String apellidos, String tipoUsuario, String numeroControl,
            String rfc, String estado, String fotografiaUrl) {
    }

    /**
     * valido=true solo si la firma es correcta y la cuenta esta ACTIVA.
     * motivo: VALIDO, INVALIDO (no lo firmo EventoITCH), INACTIVO o NO_EXISTE.
     */
    public record VerificacionQrDTO(boolean valido, String motivo, String mensaje, PersonaQrDTO persona) {
    }
}
