package mx.edu.itch.autenticacion.config;

/**
 * Quien hace la peticion, segun su token JWT. Los controladores lo reciben con @AuthenticationPrincipal.
 *
 * @param usuarioId id del perfil en ms-usuarios
 * @param username  claim "sub" del token
 * @param rol       ESTUDIANTE, DOCENTE, ADMINISTRADOR, ORGANIZADOR o INVITADO
 * @param jti       identificador del token (se compara con token_activo)
 * @param dosPasos  claim dosPasos: la sesion entro con el codigo de la verificacion en dos pasos
 * @param superAdmin claim superAdmin: la cuenta es el SUPER ADMINISTRADOR
 */
public record UsuarioAutenticado(Long usuarioId, String username, String rol, String jti, boolean dosPasos,
        boolean superAdmin) {

    /** Compatibilidad: sesion que no es super administrador. */
    public UsuarioAutenticado(Long usuarioId, String username, String rol, String jti, boolean dosPasos) {
        this(usuarioId, username, rol, jti, dosPasos, false);
    }

    /** Para las pruebas y el codigo de antes: sin verificacion en dos pasos. */
    public UsuarioAutenticado(Long usuarioId, String username, String rol, String jti) {
        this(usuarioId, username, rol, jti, false, false);
    }

    /** True si la sesion es la del SUPER ADMINISTRADOR. */
    public boolean esSuperAdministrador() {
        return superAdmin;
    }
}
