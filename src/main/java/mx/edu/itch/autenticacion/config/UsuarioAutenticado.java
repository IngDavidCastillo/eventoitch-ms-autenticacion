package mx.edu.itch.autenticacion.config;

/**
 * Quien hace la peticion, segun su token JWT. Los controladores lo reciben con @AuthenticationPrincipal.
 *
 * @param usuarioId id del perfil en ms-usuarios
 * @param username  claim "sub" del token
 * @param rol       ESTUDIANTE, DOCENTE, ADMINISTRADOR, ORGANIZADOR o INVITADO
 * @param jti       identificador del token (se compara con token_activo)
 * @param dosPasos  claim dosPasos: la sesion entro con el codigo de la verificacion en dos pasos
 */
public record UsuarioAutenticado(Long usuarioId, String username, String rol, String jti, boolean dosPasos) {

    /** Para las pruebas y el codigo de antes: sin verificacion en dos pasos. */
    public UsuarioAutenticado(Long usuarioId, String username, String rol, String jti) {
        this(usuarioId, username, rol, jti, false);
    }
}
