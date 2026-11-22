package mx.edu.itch.autenticacion.entity;

/**
 * Como termino un intento de login (tabla accesos, contrato seccion 8). Se guarda como texto.
 */
public enum ResultadoAcceso {
    /** Usuario y contrasena correctos: se emitio el token. */
    EXITOSO,
    /** El username existe pero la contrasena no coincide. */
    PASSWORD_INCORRECTA,
    /** Nadie tiene ese username. */
    USUARIO_INEXISTENTE,
    /** La cuenta estaba bloqueada por intentos fallidos (429), aunque la contrasena fuera correcta. */
    CUENTA_BLOQUEADA,
    /** El perfil esta INACTIVO en ms-usuarios (403). */
    CUENTA_INACTIVA,
    /** La contrasena es correcta pero no ha confirmado su correo (403 EMAIL_NO_VERIFICADO). */
    EMAIL_NO_VERIFICADO,
    /** La contrasena era correcta pero el codigo de la verificacion en dos pasos no. */
    DOS_PASOS_INCORRECTO,
    /** Entro con un codigo de respaldo (en lugar del de la app): vale la pena que lo sepa. */
    DOS_PASOS_RESPALDO,
    /** Entro con una llave de acceso (passkey), sin contrasena. */
    LLAVE_ACCESO
}
