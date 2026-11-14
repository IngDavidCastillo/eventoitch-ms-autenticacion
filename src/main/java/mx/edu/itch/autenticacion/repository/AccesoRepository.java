package mx.edu.itch.autenticacion.repository;

import java.util.List;
import java.util.Optional;

import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import mx.edu.itch.autenticacion.entity.Acceso;
import mx.edu.itch.autenticacion.entity.ResultadoAcceso;

public interface AccesoRepository extends JpaRepository<Acceso, Long> {

    /** GET /auth/accesos: los ultimos accesos de un usuario, mas recientes primero (el limite va en el Pageable). */
    List<Acceso> findByUsuarioIdOrderByFechaDesc(Long usuarioId, Pageable pagina);

    /** Alerta 4: true si esa cuenta ya habia entrado con exito desde esa misma IP y navegador. */
    boolean existsByUsuarioIdAndResultadoAndIpAndNavegador(Long usuarioId, ResultadoAcceso resultado, String ip,
            String navegador);

    /** Alerta 4: true si la cuenta ya tenia algun login exitoso (en el primero no se avisa). */
    boolean existsByUsuarioIdAndResultado(Long usuarioId, ResultadoAcceso resultado);

    /** Alerta 5: el ultimo login exitoso, para saber desde donde era la sesion que se va a reemplazar. */
    Optional<Acceso> findFirstByUsuarioIdAndResultadoOrderByFechaDesc(Long usuarioId, ResultadoAcceso resultado);
}
