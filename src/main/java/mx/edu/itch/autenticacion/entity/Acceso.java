package mx.edu.itch.autenticacion.entity;

import java.time.LocalDateTime;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * Tabla accesos (contrato, seccion 8): un renglon por cada intento de login, bueno o malo.
 * Sirve para las alertas de seguridad y para "Actividad reciente" en Mi perfil.
 * Nunca se guarda la contrasena que se escribio.
 */
@Entity
@Table(name = "accesos", indexes = @Index(name = "idx_accesos_usuario_fecha", columnList = "usuario_id, fecha"))
@Getter
@Setter
@NoArgsConstructor
public class Acceso {

    /** Largo maximo del User-Agent que se guarda (algunos navegadores mandan textos muy largos). */
    public static final int NAVEGADOR_MAX = 255;

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** usuarioId de ms-usuarios (sin llave foranea). null si el username no existe. */
    @Column(name = "usuario_id")
    private Long usuarioId;

    /** El username que se escribio en el login. */
    @Column(nullable = false, length = 120)
    private String username;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 25)
    private ResultadoAcceso resultado;

    /** 45 caracteres alcanzan para una IPv6. */
    @Column(length = 45)
    private String ip;

    /** Header User-Agent, recortado a NAVEGADOR_MAX. */
    @Column(length = NAVEGADOR_MAX)
    private String navegador;

    @Column(nullable = false, updatable = false)
    private LocalDateTime fecha;

    @PrePersist
    void alCrear() {
        if (fecha == null) {
            fecha = LocalDateTime.now();
        }
    }
}
