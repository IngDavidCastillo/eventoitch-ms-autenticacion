package mx.edu.itch.autenticacion.repository;

import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;

import mx.edu.itch.autenticacion.entity.Credencial;
import mx.edu.itch.autenticacion.entity.Rol;

public interface CredencialRepository extends JpaRepository<Credencial, Long> {

    /** El login acepta RFC o email con mayusculas o minusculas. */
    Optional<Credencial> findByUsernameIgnoreCase(String username);

    boolean existsByUsernameIgnoreCase(String username);

    Optional<Credencial> findByUsuarioId(Long usuarioId);

    // Login en dos pasos: el desafio que se dio al escribir la contrasena (se busca por su huella)
    Optional<Credencial> findByDesafioHash(String desafioHash);

    // DOS_PASOS_REINICIAR_ADMIN: quitarles el 2FA a los administradores
    List<Credencial> findByRolAndDosPasosActivoTrue(Rol rol);

    /** Enlace para restablecer la contrasena (se busca por la huella del token). */
    Optional<Credencial> findByRestablecerHash(String restablecerHash);
}
