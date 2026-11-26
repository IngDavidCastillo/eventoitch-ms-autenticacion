package mx.edu.itch.autenticacion.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

import java.util.List;

import mx.edu.itch.autenticacion.client.UsuariosClient;
import mx.edu.itch.autenticacion.dto.RegistroRequestDTO;
import mx.edu.itch.autenticacion.dto.UsuarioRemotoResponseDTO;
import mx.edu.itch.autenticacion.entity.Rol;
import mx.edu.itch.autenticacion.repository.CredencialRepository;
import mx.edu.itch.autenticacion.service.AuthService;

/**
 * Administrador inicial, como el root que crea MySQL al instalarse.
 * Al arrancar revisa si hay algun ADMINISTRADOR activo (en ms-usuarios) que tenga su credencial aqui.
 * Si no hay ninguno, lo crea con los datos de las variables ADMIN_*; si ya hay, no hace nada.
 * Nunca detiene el arranque: si algo falla solo lo avisa en el log y se reintenta en el siguiente arranque.
 */
@Component
public class AdministradorInicial implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AdministradorInicial.class);

    private final UsuariosClient usuariosClient;
    private final CredencialRepository credencialRepository;
    private final AuthService authService;
    private final String rfc;
    private final String email;
    private final String nombre;
    private final String apellidos;
    private final String password;

    public AdministradorInicial(UsuariosClient usuariosClient, CredencialRepository credencialRepository,
            AuthService authService,
            @Value("${admin.inicial.rfc}") String rfc,
            @Value("${admin.inicial.email}") String email,
            @Value("${admin.inicial.nombre}") String nombre,
            @Value("${admin.inicial.apellidos}") String apellidos,
            @Value("${admin.inicial.password}") String password) {
        this.usuariosClient = usuariosClient;
        this.credencialRepository = credencialRepository;
        this.authService = authService;
        this.rfc = rfc;
        this.email = email;
        this.nombre = nombre;
        this.apellidos = apellidos;
        this.password = password;
    }

    @Override
    public void run(ApplicationArguments args) {
        try {
            var administradores = usuariosClient.listarActivosPorTipo(Rol.ADMINISTRADOR.name()).stream()
                    .filter(perfil -> credencialRepository.findByUsuarioId(perfil.getId()).isPresent())
                    .toList();
            if (!administradores.isEmpty()) {
                // Ya hay administradores: si ninguno es SUPER ADMINISTRADOR, se designa al de arranque (ADMIN_RFC)
                boolean haySuper = administradores.stream()
                        .anyMatch(perfil -> Boolean.TRUE.equals(perfil.getSuperAdministrador()));
                if (!haySuper) {
                    designarSuperAdministrador(administradores);
                } else {
                    log.info("Administrador inicial: ya existe un SUPER ADMINISTRADOR, no se toca nada");
                }
                return;
            }
            if (password == null || password.isBlank()) {
                log.warn("Administrador inicial: no hay ningun ADMINISTRADOR y falta ADMIN_PASSWORD, no se pudo crear");
                return;
            }

            RegistroRequestDTO dto = new RegistroRequestDTO();
            dto.setRfc(rfc);
            dto.setEmail(email);
            dto.setNombre(nombre);
            dto.setApellidos(apellidos);
            dto.setPassword(password);
            dto.setTipoUsuario(Rol.ADMINISTRADOR);
            // Lo crea el sistema al arrancar (no hay un administrador que lo pida): solicitante null, comoSuper=true
            authService.registrarPorAdministrador(dto, null, true);
            log.info("Administrador inicial: se creo el SUPER ADMINISTRADOR con username {}", rfc.toUpperCase());
        } catch (RuntimeException e) {
            log.warn("Administrador inicial: no se pudo revisar o crear ({}); se reintenta en el siguiente arranque",
                    e.getMessage());
        }
    }

    /**
     * Ya hay administradores pero ninguno es SUPER ADMINISTRADOR: se designa al administrador de arranque
     * (el del username ADMIN_RFC). Asi un sistema que ya tenia administradores de antes consigue su super.
     */
    private void designarSuperAdministrador(List<UsuarioRemotoResponseDTO> administradores) {
        String username = rfc == null ? null : rfc.toUpperCase();
        var elegido = administradores.stream()
                .filter(perfil -> credencialRepository.findByUsuarioId(perfil.getId())
                        .filter(c -> c.getUsername().equalsIgnoreCase(username)).isPresent())
                .findFirst();
        if (elegido.isEmpty()) {
            log.warn("Administrador inicial: hay administradores pero ninguno con username {}; "
                    + "no se designo un SUPER ADMINISTRADOR. Ajusta ADMIN_RFC al de tu administrador principal.",
                    username);
            return;
        }
        Long id = elegido.get().getId();
        usuariosClient.marcarSuperAdministrador(id);
        credencialRepository.findByUsuarioId(id).ifPresent(c -> {
            c.setSuperAdministrador(true);
            credencialRepository.save(c);
        });
        log.info("Administrador inicial: se designo SUPER ADMINISTRADOR al administrador {} (usuarioId {})", username, id);
    }
}
