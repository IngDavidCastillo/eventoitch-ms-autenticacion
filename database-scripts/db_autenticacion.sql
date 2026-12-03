-- =====================================================================
-- EventoITCH · ms-autenticacion · base de datos db_autenticacion (MySQL 8)
-- Credenciales (usuario + contrasena cifrada), sesiones JWT, verificacion
-- en dos pasos, codigos de respaldo, llaves de acceso (passkeys) y bitacora
-- de accesos.
-- usuario_id es una referencia LOGICA a db_usuarios.usuarios.id (otra base,
-- otro microservicio): por eso no lleva llave foranea.
-- Dentro de esta base, codigos_respaldo y llaves_acceso SI apuntan a
-- credenciales.usuario_id con llave foranea.
-- =====================================================================

CREATE DATABASE IF NOT EXISTS db_autenticacion
  CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
USE db_autenticacion;

CREATE TABLE IF NOT EXISTS credenciales (
    id                     BIGINT        NOT NULL AUTO_INCREMENT,
    usuario_id             BIGINT        NOT NULL,   -- -> db_usuarios.usuarios.id
    username               VARCHAR(120)  NOT NULL,   -- numero de control, RFC o email
    password_hash          VARCHAR(100)  NOT NULL,   -- BCrypt
    rol                    ENUM('ADMINISTRADOR','DOCENTE','ESTUDIANTE','INVITADO','ORGANIZADOR') NOT NULL,
    super_administrador    BIT(1)        NOT NULL DEFAULT 0,
    token_activo           VARCHAR(36)   NULL,       -- id (jti) del JWT vigente; NULL = sin sesion
    ultima_actividad       DATETIME(6)   NULL,       -- para el cierre por inactividad
    ultimo_acceso          DATETIME(6)   NULL,
    intentos_fallidos      INT           NOT NULL DEFAULT 0,
    bloqueada_hasta        DATETIME(6)   NULL,
    debe_cambiar_password  BIT(1)        NOT NULL DEFAULT 0,
    restablecer_hash       VARCHAR(64)   NULL,       -- enlace "olvide mi contrasena"
    restablecer_expira     DATETIME(6)   NULL,
    dos_pasos_activo       BIT(1)        NOT NULL DEFAULT 0,
    dos_pasos_secreto      VARCHAR(255)  NULL,       -- secreto TOTP cifrado
    dos_pasos_ultimo_paso  BIGINT        NULL,       -- evita reusar el mismo codigo
    desafio_hash           VARCHAR(64)   NULL,       -- segundo paso del login
    desafio_expira         DATETIME(6)   NULL,
    desafio_intentos       INT           NOT NULL DEFAULT 0,
    fecha_creacion         DATETIME(6)   NOT NULL,
    CONSTRAINT pk_credenciales PRIMARY KEY (id),
    CONSTRAINT uk_credenciales_usuario UNIQUE (usuario_id),
    CONSTRAINT uk_credenciales_username UNIQUE (username),
    CONSTRAINT uk_credenciales_restablecer UNIQUE (restablecer_hash),
    CONSTRAINT uk_credenciales_desafio UNIQUE (desafio_hash)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS accesos (
    id          BIGINT        NOT NULL AUTO_INCREMENT,
    usuario_id  BIGINT        NULL,      -- NULL si el usuario no existe
    username    VARCHAR(120)  NOT NULL,
    resultado   ENUM('CUENTA_BLOQUEADA','CUENTA_INACTIVA','DOS_PASOS_INCORRECTO','DOS_PASOS_RESPALDO',
                     'EMAIL_NO_VERIFICADO','EXITOSO','LLAVE_ACCESO','PASSWORD_INCORRECTA','USUARIO_INEXISTENTE') NOT NULL,
    ip          VARCHAR(45)   NULL,
    navegador   VARCHAR(255)  NULL,
    fecha       DATETIME(6)   NOT NULL,
    CONSTRAINT pk_accesos PRIMARY KEY (id),
    INDEX idx_accesos_usuario_fecha (usuario_id, fecha)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS codigos_respaldo (
    id              BIGINT        NOT NULL AUTO_INCREMENT,
    usuario_id      BIGINT        NOT NULL,
    codigo_hash     VARCHAR(100)  NOT NULL,   -- BCrypt
    usado_en        DATETIME(6)   NULL,
    fecha_creacion  DATETIME(6)   NOT NULL,
    CONSTRAINT pk_codigos_respaldo PRIMARY KEY (id),
    INDEX idx_codigos_usuario (usuario_id),
    CONSTRAINT fk_codigos_credencial FOREIGN KEY (usuario_id)
        REFERENCES credenciales (usuario_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS llaves_acceso (
    id              BIGINT         NOT NULL AUTO_INCREMENT,
    usuario_id      BIGINT         NOT NULL,
    credencial_id   VARCHAR(255)   NOT NULL,   -- id WebAuthn de la llave
    llave_publica   VARCHAR(1024)  NOT NULL,
    contador        BIGINT         NOT NULL DEFAULT 0,
    nombre          VARCHAR(80)    NOT NULL,
    ultimo_uso      DATETIME(6)    NULL,
    fecha_creacion  DATETIME(6)    NOT NULL,
    CONSTRAINT pk_llaves_acceso PRIMARY KEY (id),
    CONSTRAINT uk_llaves_credencial UNIQUE (credencial_id),
    INDEX idx_llaves_usuario (usuario_id),
    CONSTRAINT fk_llaves_credencial FOREIGN KEY (usuario_id)
        REFERENCES credenciales (usuario_id) ON DELETE CASCADE
) ENGINE=InnoDB;
