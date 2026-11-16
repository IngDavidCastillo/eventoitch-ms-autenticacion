package mx.edu.itch.autenticacion.repository;

import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;

import mx.edu.itch.autenticacion.entity.Credencial;

public interface CredencialRepository extends JpaRepository<Credencial, Long> {

    /** El login acepta RFC o email con mayusculas o minusculas. */
    Optional<Credencial> findByUsernameIgnoreCase(String username);

    boolean existsByUsernameIgnoreCase(String username);

    Optional<Credencial> findByUsuarioId(Long usuarioId);

    /** Enlace para restablecer la contrasena (se busca por la huella del token). */
    Optional<Credencial> findByRestablecerHash(String restablecerHash);
}
