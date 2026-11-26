package mx.edu.itch.autenticacion.entity;

import java.time.LocalDateTime;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * Tabla credenciales (contrato, seccion 8). usuario_id apunta a ms-usuarios sin llave foranea.
 */
@Entity
@Table(name = "credenciales")
@Getter
@Setter
@NoArgsConstructor
public class Credencial {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "usuario_id", nullable = false, unique = true)
    private Long usuarioId;

    /** Numero de control, RFC o email (por eso 120, el mismo largo que el email en ms-usuarios). */
    @Column(nullable = false, unique = true, length = 120)
    private String username;

    @Column(name = "password_hash", nullable = false, length = 100)
    private String passwordHash;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private Rol rol;

    @Column(name = "ultimo_acceso")
    private LocalDateTime ultimoAcceso;

    /** jti del ultimo token emitido. El logout lo borra y GET /validar lo revisa. */
    @Column(name = "token_activo", length = 36)
    private String tokenActivo;

    /**
     * Ultima vez que se uso el token (login o GET /validar). Si pasan mas de jwt.inactividad-minutos
     * sin usarse, la sesion se cierra por inactividad.
     */
    @Column(name = "ultima_actividad")
    private LocalDateTime ultimaActividad;

    /**
     * Contrasenas incorrectas seguidas. Un login correcto lo regresa a 0. Al llegar a
     * seguridad.intentos-maximos la cuenta se bloquea y vuelve a 0.
     * DEFAULT 0 para que las filas que ya existen queden en 0 al crear la columna.
     */
    @Column(name = "intentos_fallidos", nullable = false, columnDefinition = "INT NOT NULL DEFAULT 0")
    private int intentosFallidos;

    /** Hasta cuando no se puede iniciar sesion por intentos fallidos (null = no esta bloqueada). */
    @Column(name = "bloqueada_hasta")
    private LocalDateTime bloqueadaHasta;

    /**
     * true cuando un ADMINISTRADOR le puso una contrasena temporal: en el siguiente login no se da el token
     * hasta que la persona ponga una suya. DEFAULT 0 para que las filas que ya existen queden en false.
     */
    @Column(name = "debe_cambiar_password", nullable = false, columnDefinition = "BIT(1) NOT NULL DEFAULT 0")
    private boolean debeCambiarPassword;

    /**
     * Enlace para restablecer la contrasena que pidio un ADMINISTRADOR: huella SHA-256 del token (el token
     * nunca se guarda) y hasta cuando sirve. Un solo enlace vigente por cuenta; al usarlo se borran.
     */
    @Column(name = "restablecer_hash", length = 64, unique = true)
    private String restablecerHash;

    @Column(name = "restablecer_expira")
    private LocalDateTime restablecerExpira;

    /** Verificacion en dos pasos (TOTP) encendida. DEFAULT 0: las cuentas que ya existen quedan sin 2FA. */
    /** true si la cuenta es el SUPER ADMINISTRADOR. Se sincroniza con ms-usuarios en cada login. */
    @Column(name = "super_administrador", nullable = false, columnDefinition = "BIT(1) NOT NULL DEFAULT 0")
    private boolean superAdministrador;

    @Column(name = "dos_pasos_activo", nullable = false, columnDefinition = "BIT(1) NOT NULL DEFAULT 0")
    private boolean dosPasosActivo;

    /** Secreto TOTP cifrado con DOS_PASOS_LLAVE (CifradoSecreto). Existe desde "iniciar", aunque no este activo. */
    @Column(name = "dos_pasos_secreto", length = 255)
    private String dosPasosSecreto;

    /** Ultimo paso de 30 s aceptado: un codigo de ese paso o anterior ya no sirve (no se puede reusar). */
    @Column(name = "dos_pasos_ultimo_paso")
    private Long dosPasosUltimoPaso;

    /** Desafio del login en dos pasos: huella SHA-256 (el desafio nunca se guarda), vence en 5 min. */
    @Column(name = "desafio_hash", length = 64, unique = true)
    private String desafioHash;

    @Column(name = "desafio_expira")
    private LocalDateTime desafioExpira;

    /** Codigos equivocados con el desafio actual; a los 5 se anula y hay que volver a escribir la contrasena. */
    @Column(name = "desafio_intentos", nullable = false, columnDefinition = "INT NOT NULL DEFAULT 0")
    private int desafioIntentos;

    @Column(name = "fecha_creacion", nullable = false, updatable = false)
    private LocalDateTime fechaCreacion;

    @PrePersist
    void alCrear() {
        fechaCreacion = LocalDateTime.now();
    }
}
