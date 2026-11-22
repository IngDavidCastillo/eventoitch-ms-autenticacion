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
 * Tabla llaves_acceso (contrato, seccion 8): las llaves de acceso (passkeys / WebAuthn) de cada cuenta.
 * Solo se guarda la llave PUBLICA; la privada y la huella o el rostro nunca salen del celular o la compu.
 * Con una llave se entra sin contrasena y cuenta como verificacion en dos pasos.
 */
@Entity
@Table(name = "llaves_acceso", indexes = @Index(name = "idx_llaves_usuario", columnList = "usuario_id"))
@Getter
@Setter
@NoArgsConstructor
public class LlaveAcceso {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "usuario_id", nullable = false)
    private Long usuarioId;

    /** Identificador que da el navegador a la llave (base64url). */
    @Column(name = "credencial_id", nullable = false, unique = true, length = 255)
    private String credencialId;

    /** Llave publica en formato COSE (base64url). Con ella se revisa la firma de cada inicio de sesion. */
    @Column(name = "llave_publica", nullable = false, length = 1024)
    private String llavePublica;

    /** Contador de firmas que manda el autenticador (ayuda a detectar llaves clonadas). */
    @Column(name = "contador", nullable = false, columnDefinition = "BIGINT NOT NULL DEFAULT 0")
    private long contador;

    /** Nombre para reconocerla en Mi perfil, por ejemplo "Chrome en Windows". */
    @Column(name = "nombre", nullable = false, length = 80)
    private String nombre;

    @Column(name = "fecha_creacion", nullable = false, updatable = false)
    private LocalDateTime fechaCreacion;

    @Column(name = "ultimo_uso")
    private LocalDateTime ultimoUso;

    @PrePersist
    void alCrear() {
        fechaCreacion = LocalDateTime.now();
    }
}
