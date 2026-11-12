package mx.edu.itch.autenticacion.service;

import java.time.LocalDateTime;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import lombok.RequiredArgsConstructor;
import mx.edu.itch.autenticacion.client.UsuariosClient;
import mx.edu.itch.autenticacion.config.JwtService;
import mx.edu.itch.autenticacion.config.UsuarioAutenticado;
import mx.edu.itch.autenticacion.dto.AuthResponseDTO;
import mx.edu.itch.autenticacion.dto.LoginRequestDTO;
import mx.edu.itch.autenticacion.dto.PasswordRequestDTO;
import mx.edu.itch.autenticacion.dto.RegistroRequestDTO;
import mx.edu.itch.autenticacion.dto.UsuarioRemotoResponseDTO;
import mx.edu.itch.autenticacion.dto.ValidarResponseDTO;
import mx.edu.itch.autenticacion.entity.Credencial;
import mx.edu.itch.autenticacion.entity.Rol;
import mx.edu.itch.autenticacion.exception.ConflictoException;
import mx.edu.itch.autenticacion.exception.NoAutenticadoException;
import mx.edu.itch.autenticacion.exception.RecursoNoEncontradoException;
import mx.edu.itch.autenticacion.exception.SinPermisoException;
import mx.edu.itch.autenticacion.exception.ValidacionException;
import mx.edu.itch.autenticacion.mapper.RegistroMapper;
import mx.edu.itch.autenticacion.repository.CredencialRepository;

/**
 * Registro, login, logout, validacion de token y cambio de contrasena (contrato, seccion 8).
 * El registro y el login no usan @Transactional porque llaman a otro microservicio:
 * una transaccion abierta mientras esperamos a ms-usuarios bloquearia la conexion a la base.
 */
@Service
@RequiredArgsConstructor
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);

    /** El registro publico solo crea estas cuentas; las demas las crea un ADMINISTRADOR. */
    private static final Set<Rol> ROLES_PUBLICOS = EnumSet.of(Rol.ESTUDIANTE, Rol.INVITADO);

    private static final String CREDENCIALES_INCORRECTAS = "Usuario o contrasena incorrectos";

    private final CredencialRepository credencialRepository;
    private final UsuariosClient usuariosClient;
    private final RegistroMapper registroMapper;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    /** Minutos sin usar el token para que la sesion se cierre sola (JWT_INACTIVIDAD_MINUTOS). */
    @Value("${jwt.inactividad-minutos:15}")
    private long inactividadMinutos;

    /** POST /auth/registro: solo ESTUDIANTE o INVITADO. */
    public AuthResponseDTO registrarPublico(RegistroRequestDTO dto) {
        if (!ROLES_PUBLICOS.contains(dto.getTipoUsuario())) {
            throw new SinPermisoException(
                    "El registro publico solo permite cuentas ESTUDIANTE o INVITADO; las demas las crea un administrador");
        }
        return registrar(dto);
    }

    /** POST /auth/admin/registro: un ADMINISTRADOR crea cuentas de cualquier rol. */
    public AuthResponseDTO registrarPorAdministrador(RegistroRequestDTO dto) {
        return registrar(dto);
    }

    /** Flujo de registro paso a paso (contrato, seccion 8). */
    private AuthResponseDTO registrar(RegistroRequestDTO dto) {
        // 1. Calcular el username y revisar que no exista
        String username = registroMapper.calcularUsername(dto);
        if (username == null) {
            String campo = switch (dto.getTipoUsuario()) {
                case ESTUDIANTE -> "numeroControl";
                case INVITADO -> "email";
                default -> "rfc";
            };
            throw new ValidacionException("Hay datos faltantes o con formato incorrecto",
                    List.of(campo + ": es obligatorio para " + dto.getTipoUsuario()));
        }
        // Si la cuenta existe pero su perfil esta INACTIVO, se deja pasar: el registro la reactiva
        Optional<Credencial> anterior = credencialRepository.findByUsernameIgnoreCase(username);
        if (anterior.isPresent() && perfilActivo(anterior.get().getUsuarioId())) {
            throw new ConflictoException("Ya existe una cuenta con el username " + username);
        }

        // 2. Crear el perfil en ms-usuarios (si estaba INACTIVO, ms-usuarios lo reactiva y devuelve el mismo id)
        UsuarioRemotoResponseDTO perfil = usuariosClient.crear(registroMapper.toUsuarioRemoto(dto));

        // 3. Guardar la credencial con la contrasena en BCrypt.
        //    Si es una cuenta reactivada se reutiliza su credencial con la contrasena nueva.
        String jti = jwtService.nuevoJti();
        Credencial credencial = credencialRepository.findByUsuarioId(perfil.getId())
                .or(() -> anterior)
                .orElseGet(Credencial::new);
        credencial.setUsuarioId(perfil.getId());
        credencial.setUsername(username);
        credencial.setPasswordHash(passwordEncoder.encode(dto.getPassword()));
        credencial.setRol(dto.getTipoUsuario());
        credencial.setUltimoAcceso(LocalDateTime.now());
        credencial.setUltimaActividad(credencial.getUltimoAcceso());
        credencial.setTokenActivo(jti);
        try {
            credencial = credencialRepository.saveAndFlush(credencial);
        } catch (RuntimeException e) {
            // 4. Compensar: dejar el perfil INACTIVO (borrado logico); si se vuelve a registrar, se reactiva
            compensar(perfil.getId());
            throw e;
        }

        // 5. Generar el JWT (y pasar el aviso del correo de bienvenida que mando ms-usuarios)
        AuthResponseDTO respuesta = respuesta(credencial, jti);
        respuesta.setAvisoCorreo(perfil.getAvisoCorreo());
        return respuesta;
    }

    /** true si el perfil existe en ms-usuarios y esta ACTIVO. */
    private boolean perfilActivo(Long usuarioId) {
        try {
            return !"INACTIVO".equals(usuariosClient.buscarPorId(usuarioId).getEstado());
        } catch (RecursoNoEncontradoException e) {
            return false;
        }
    }

    private void compensar(Long usuarioId) {
        try {
            usuariosClient.eliminar(usuarioId);
            log.info("Compensacion: el perfil {} quedo INACTIVO en ms-usuarios", usuarioId);
        } catch (RuntimeException e) {
            // Si la compensacion tambien falla, queda registrado para desactivarlo a mano
            log.error("No se pudo compensar el perfil {} en ms-usuarios; hay que desactivarlo a mano", usuarioId, e);
        }
    }

    /** POST /auth/login */
    public AuthResponseDTO login(LoginRequestDTO dto) {
        Credencial credencial = credencialRepository.findByUsernameIgnoreCase(dto.getUsername().trim())
                .orElseThrow(() -> new NoAutenticadoException(CREDENCIALES_INCORRECTAS));
        if (!passwordEncoder.matches(dto.getPassword(), credencial.getPasswordHash())) {
            throw new NoAutenticadoException(CREDENCIALES_INCORRECTAS);
        }

        // Un usuario INACTIVO en ms-usuarios no puede entrar (403)
        UsuarioRemotoResponseDTO perfil;
        try {
            perfil = usuariosClient.buscarPorId(credencial.getUsuarioId());
        } catch (RecursoNoEncontradoException e) {
            throw new NoAutenticadoException("El perfil de esta cuenta ya no existe");
        }
        if ("INACTIVO".equals(perfil.getEstado())) {
            throw new SinPermisoException("Tu cuenta esta inactiva, contacta al administrador");
        }

        // Si un administrador cambio el tipo de usuario en ms-usuarios, el rol se actualiza aqui
        if (perfil.getTipoUsuario() != null) {
            credencial.setRol(Rol.valueOf(perfil.getTipoUsuario()));
        }

        String jti = jwtService.nuevoJti();
        credencial.setTokenActivo(jti);
        credencial.setUltimoAcceso(LocalDateTime.now());
        credencial.setUltimaActividad(credencial.getUltimoAcceso());
        credencialRepository.save(credencial);
        return respuesta(credencial, jti);
    }

    /** POST /auth/logout: borra token_activo si el token que llega es el ultimo emitido. */
    @Transactional
    public void logout(UsuarioAutenticado solicitante) {
        Credencial credencial = obtener(solicitante);
        if (solicitante.jti() != null && solicitante.jti().equals(credencial.getTokenActivo())) {
            credencial.setTokenActivo(null);
            credencialRepository.save(credencial);
        }
    }

    /**
     * GET /auth/validar: firma y expiracion (ya las reviso el filtro), que la sesion siga abierta
     * y que el token no lleve mas de jwt.inactividad-minutos sin usarse.
     * Si sigue activa, esta llamada cuenta como uso: renueva ultimaActividad.
     * Si ya paso el tiempo, cierra la sesion (borra token_activo) y responde 401.
     * noRollbackFor: el cierre por inactividad se guarda aunque despues se lance el 401.
     */
    @Transactional(noRollbackFor = NoAutenticadoException.class)
    public ValidarResponseDTO validar(UsuarioAutenticado solicitante) {
        Credencial credencial = obtener(solicitante);
        if (credencial.getTokenActivo() == null || !credencial.getTokenActivo().equals(solicitante.jti())) {
            throw new NoAutenticadoException("La sesion ya fue cerrada, inicia sesion de nuevo");
        }

        LocalDateTime ahora = LocalDateTime.now();
        if (inactiva(credencial, ahora)) {
            credencial.setTokenActivo(null);
            credencialRepository.save(credencial);
            throw new NoAutenticadoException("La sesion se cerro por inactividad (" + inactividadMinutos
                    + " minutos sin usarse), inicia sesion de nuevo");
        }

        credencial.setUltimaActividad(ahora);
        credencialRepository.save(credencial);
        LocalDateTime inactivaEn = inactividadMinutos > 0 ? ahora.plusMinutes(inactividadMinutos) : null;
        return new ValidarResponseDTO(true, credencial.getUsuarioId(), credencial.getUsername(),
                credencial.getRol().name(), ahora, inactivaEn);
    }

    /** true si el token lleva mas de inactividadMinutos sin usarse (0 o menos = sin limite por inactividad). */
    private boolean inactiva(Credencial credencial, LocalDateTime ahora) {
        LocalDateTime ultimoUso = credencial.getUltimaActividad() != null
                ? credencial.getUltimaActividad()
                : credencial.getUltimoAcceso();
        return inactividadMinutos > 0 && ultimoUso != null
                && ultimoUso.plusMinutes(inactividadMinutos).isBefore(ahora);
    }

    /** PUT /auth/password: solo su propia cuenta. */
    @Transactional
    public void cambiarPassword(UsuarioAutenticado solicitante, PasswordRequestDTO dto) {
        Credencial credencial = obtener(solicitante);
        if (!passwordEncoder.matches(dto.getPasswordActual(), credencial.getPasswordHash())) {
            throw new ValidacionException("La contrasena actual no coincide");
        }
        credencial.setPasswordHash(passwordEncoder.encode(dto.getPasswordNueva()));
        credencialRepository.save(credencial);
    }

    private Credencial obtener(UsuarioAutenticado solicitante) {
        return credencialRepository.findByUsuarioId(solicitante.usuarioId())
                .orElseThrow(() -> new NoAutenticadoException("La cuenta de este token ya no existe"));
    }

    private AuthResponseDTO respuesta(Credencial credencial, String jti) {
        String rol = credencial.getRol().name();
        String token = jwtService.generar(credencial.getUsername(), credencial.getUsuarioId(), rol, jti);
        return new AuthResponseDTO(token, "Bearer", jwtService.getExpiracionSegundos(),
                credencial.getUsuarioId(), credencial.getRol());
    }
}
