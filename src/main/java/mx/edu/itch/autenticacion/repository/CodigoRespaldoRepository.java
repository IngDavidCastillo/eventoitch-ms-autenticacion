package mx.edu.itch.autenticacion.repository;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.transaction.annotation.Transactional;

import mx.edu.itch.autenticacion.entity.CodigoRespaldo;

public interface CodigoRespaldoRepository extends JpaRepository<CodigoRespaldo, Long> {

    /** Los que todavia sirven. */
    List<CodigoRespaldo> findByUsuarioIdAndUsadoEnIsNull(Long usuarioId);

    long countByUsuarioIdAndUsadoEnIsNull(Long usuarioId);

    /** Al generar otros 10, al desactivar el 2FA o si un administrador lo quita. */
    @Transactional
    void deleteByUsuarioId(Long usuarioId);
}
