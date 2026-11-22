package mx.edu.itch.autenticacion.repository;

import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;

import mx.edu.itch.autenticacion.entity.LlaveAcceso;

public interface LlaveAccesoRepository extends JpaRepository<LlaveAcceso, Long> {

    List<LlaveAcceso> findByUsuarioIdOrderByFechaCreacionDesc(Long usuarioId);

    Optional<LlaveAcceso> findByCredencialId(String credencialId);

    long countByUsuarioId(Long usuarioId);
}
