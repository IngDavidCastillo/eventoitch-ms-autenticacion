package mx.edu.itch.autenticacion.entity;

import java.time.LocalDateTime;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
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
 * Tabla codigos_respaldo (contrato, seccion 8): 10 codigos por cuenta para entrar si se pierde el celular.
 * Se guardan con BCrypt (como las contrasenas) y cada uno sirve una sola vez (usado_en).
 */
@Entity
@Table(name = "codigos_respaldo", indexes = @Index(name = "idx_codigos_usuario", columnList = "usuario_id"))
@Getter
@Setter
@NoArgsConstructor
public class CodigoRespaldo {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "usuario_id", nullable = false)
    private Long usuarioId;

    @Column(name = "codigo_hash", nullable = false, length = 100)
    private String codigoHash;

    /** Cuando se uso (null = todavia sirve). */
    @Column(name = "usado_en")
    private LocalDateTime usadoEn;

    @Column(name = "fecha_creacion", nullable = false, updatable = false)
    private LocalDateTime fechaCreacion;

    public CodigoRespaldo(Long usuarioId, String codigoHash) {
        this.usuarioId = usuarioId;
        this.codigoHash = codigoHash;
    }

    @PrePersist
    void alCrear() {
        fechaCreacion = LocalDateTime.now();
    }
}
