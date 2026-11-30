package mx.edu.itch.autenticacion.service;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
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
import mx.edu.itch.autenticacion.client.NotificacionClient;
import mx.edu.itch.autenticacion.client.UsuariosClient;
import mx.edu.itch.autenticacion.config.DatosCliente;
import mx.edu.itch.autenticacion.config.DosPasosObligatorio;
import mx.edu.itch.autenticacion.config.JwtService;
import mx.edu.itch.autenticacion.config.UsuarioAutenticado;
import mx.edu.itch.autenticacion.dto.AuthResponseDTO;
import mx.edu.itch.autenticacion.dto.DosPasosPendienteDTO;
import mx.edu.itch.autenticacion.dto.LoginDosPasosRequestDTO;
import mx.edu.itch.autenticacion.dto.LoginRequestDTO;
import mx.edu.itch.autenticacion.dto.PasswordRequestDTO;
import mx.edu.itch.autenticacion.dto.PasswordTemporalPendienteDTO;
import mx.edu.itch.autenticacion.dto.PasswordTemporalRequestDTO;
import mx.edu.itch.autenticacion.dto.RegistroRequestDTO;
import mx.edu.itch.autenticacion.dto.RestablecerPasswordRequestDTO;
import mx.edu.itch.autenticacion.dto.UsuarioRemotoRequestDTO;
import mx.edu.itch.autenticacion.dto.UsuarioRemotoResponseDTO;
import mx.edu.itch.autenticacion.dto.ValidarResponseDTO;
import mx.edu.itch.autenticacion.entity.Credencial;
import mx.edu.itch.autenticacion.entity.ResultadoAcceso;
import mx.edu.itch.autenticacion.entity.Rol;
import mx.edu.itch.autenticacion.exception.ConflictoException;
import mx.edu.itch.autenticacion.exception.CuentaBloqueadaException;
import mx.edu.itch.autenticacion.exception.EmailNoVerificadoException;
import mx.edu.itch.autenticacion.exception.NoAutenticadoException;
import mx.edu.itch.autenticacion.exception.RecursoNoEncontradoException;
import mx.edu.itch.autenticacion.exception.SinPermisoException;
import mx.edu.itch.autenticacion.exception.ValidacionException;
import mx.edu.itch.autenticacion.mapper.RegistroMapper;
import mx.edu.itch.autenticacion.repository.CredencialRepository;
import mx.edu.itch.autenticacion.repository.LlaveAccesoRepository;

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
    @Value("${jwt.inactividad-minutos:60}")
    private long inactividadMinutos;

    /** Contrasenas incorrectas seguidas antes de bloquear (SEGURIDAD_INTENTOS_MAXIMOS). */
    @Value("${seguridad.intentos-maximos:5}")
    private int intentosMaximos;

    /** Cuanto dura el bloqueo (SEGURIDAD_BLOQUEO_MINUTOS). */
    @Value("${seguridad.bloqueo-minutos:15}")
    private long bloqueoMinutos;

    private static final DateTimeFormatter HORA = DateTimeFormatter.ofPattern("HH:mm");

    private final AccesoService accesoService;
    private final AlertaSeguridadService alertaSeguridadService;
    private final PoliticaPassword politicaPassword;
    private final GeneradorPassword generadorPassword;
    private final NotificacionClient notificacionClient;
    private final DosPasosService dosPasosService;
    private final DosPasosObligatorio dosPasosObligatorio;
    private final LlaveAccesoRepository llaveAccesoRepository;

    /** URL publica del front, para el enlace del correo de cuenta nueva (FRONT_URL). */
    @Value("${front.url:http://localhost:5173}")
    private String frontUrl;

    /** false = deja entrar aunque no haya confirmado su correo (VERIFICACION_EMAIL_OBLIGATORIA). */
    @Value("${verificacion.email-obligatoria:true}")
    private boolean emailObligatorio = true;

    /** POST /auth/registro: solo ESTUDIANTE o INVITADO. */
    public AuthResponseDTO registrarPublico(RegistroRequestDTO dto, DatosCliente cliente) {
        if (!ROLES_PUBLICOS.contains(dto.getTipoUsuario())) {
            throw new SinPermisoException(
                    "El registro publico solo permite cuentas ESTUDIANTE o INVITADO; las demas las crea un administrador");
        }
        if (dto.getPassword() == null || dto.getPassword().isBlank()) {
            throw new ValidacionException("Hay datos faltantes o con formato incorrecto",
                    List.of("password: es obligatoria"));
        }
        AuthResponseDTO respuesta = registrar(dto, false, false);
        if (Boolean.TRUE.equals(respuesta.getRequiereVerificarEmail())) {
            return respuesta; // sin sesion hasta que confirme su correo con el codigo
        }
        // El registro deja la sesion abierta: cuenta como su primer acceso (asi ese navegador ya es "conocido")
        accesoService.registrar(respuesta.getUsuarioId(), registroMapper.calcularUsername(dto), ResultadoAcceso.EXITOSO,
                cliente);
        return respuesta;
    }

    /**
     * POST /auth/admin/registro: un ADMINISTRADOR crea cuentas de cualquier rol. La contrasena siempre queda como
     * temporal (la persona pone la suya en su primer login) y no se abre sesion (la respuesta no trae token).
     * Si el administrador no escribe contrasena, el sistema genera una y la manda por correo con el usuario;
     * si el correo no sale, la respuesta trae passwordTemporal para que el administrador se la de en persona.
     */
    public AuthResponseDTO registrarPorAdministrador(RegistroRequestDTO dto, UsuarioAutenticado solicitante) {
        return registrarPorAdministrador(dto, solicitante, false);
    }

    /** comoSuper=true solo lo usa el arranque (AdministradorInicial) para crear el SUPER ADMINISTRADOR. */
    public AuthResponseDTO registrarPorAdministrador(RegistroRequestDTO dto, UsuarioAutenticado solicitante,
            boolean comoSuper) {
        // Crear administradores es solo del SUPER ADMINISTRADOR (o el sistema al arrancar)
        if (dto.getTipoUsuario() == Rol.ADMINISTRADOR && !comoSuper
                && (solicitante == null || !solicitante.esSuperAdministrador())) {
            throw new SinPermisoException("Solo el super administrador puede crear administradores");
        }
        boolean generada = dto.getPassword() == null || dto.getPassword().isBlank();
        if (generada) {
            dto.setPassword(generadorPassword.generar());
        }
        AuthResponseDTO respuesta = registrar(dto, true, comoSuper);
        String username = registroMapper.calcularUsername(dto);
        if (dto.getTipoUsuario() == Rol.ADMINISTRADOR) {
            // Alerta 6: avisar a los demas administradores
            alertaSeguridadService.nuevoAdministrador(respuesta.getUsuarioId(), username,
                    solicitante != null ? solicitante.usuarioId() : null);
        }
        if (generada) {
            boolean enviado = notificacionClient.enviarYEsperar(respuesta.getUsuarioId(), "Tu cuenta de EventoITCH",
                    // HTML: ms-notificaciones manda el mensaje como HTML (los datos de la persona van escapados)
                    "<p>Hola " + CorreoHtml.escapar(dto.getNombre())
                            + ", un administrador te cre&oacute; una cuenta en EventoITCH.</p>"
                            + "<p>Usuario: <b>" + CorreoHtml.escapar(username) + "</b><br>"
                            + "Contrase&ntilde;a temporal: <b>" + CorreoHtml.escapar(dto.getPassword()) + "</b></p>"
                            + "<p>" + CorreoHtml.enlace(frontUrl.replaceAll("/+$", "") + "/login", "Entra aqu&iacute;")
                            + ". La primera vez te pedir&aacute; cambiar la contrase&ntilde;a por una tuya; "
                            + "la temporal deja de servir en ese momento.</p>"
                            + "<p>Equipo EventoITCH</p>");
            respuesta.setCredencialesEnviadas(enviado);
            if (!enviado) {
                // Sin correo: se la damos al administrador (solo en esta respuesta, nunca se guarda en claro)
                respuesta.setPasswordTemporal(dto.getPassword());
            }
        }
        return respuesta;
    }

    /**
     * Flujo de registro paso a paso (contrato, seccion 8). porAdministrador: la contrasena queda como temporal
     * y no se abre sesion para la cuenta nueva (sin token).
     */
    private AuthResponseDTO registrar(RegistroRequestDTO dto, boolean porAdministrador, boolean comoSuper) {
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
        // La contrasena se revisa antes de crear el perfil, para no dejar perfiles a medias
        politicaPassword.validar(dto.getPassword(), username);
        // Si la cuenta existe pero su perfil esta INACTIVO, se deja pasar: el registro la reactiva
        Optional<Credencial> anterior = credencialRepository.findByUsernameIgnoreCase(username);
        if (anterior.isPresent() && perfilActivo(anterior.get().getUsuarioId())) {
            throw new ConflictoException("Ya existe una cuenta con el username " + username);
        }

        // 2. Crear el perfil en ms-usuarios (si estaba INACTIVO, ms-usuarios lo reactiva y devuelve el mismo id).
        //    Las cuentas que crea un ADMINISTRADOR nacen con el correo verificado (el responde por ellas); las del
        //    registro publico quedan sin verificar y ms-usuarios les manda el codigo de 6 digitos.
        UsuarioRemotoRequestDTO remoto = registroMapper.toUsuarioRemoto(dto);
        remoto.setEmailVerificado(porAdministrador ? Boolean.TRUE : null);
        remoto.setSuperAdministrador(comoSuper ? Boolean.TRUE : null);
        UsuarioRemotoResponseDTO perfil = usuariosClient.crear(remoto);
        boolean sinSesion = porAdministrador || debeVerificar(perfil);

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
        credencial.setTokenActivo(sinSesion ? null : jti);
        credencial.setDebeCambiarPassword(porAdministrador);
        credencial.setSuperAdministrador(Boolean.TRUE.equals(perfil.getSuperAdministrador()));
        try {
            credencial = credencialRepository.saveAndFlush(credencial);
        } catch (RuntimeException e) {
            // 4. Compensar: dejar el perfil INACTIVO (borrado logico); si se vuelve a registrar, se reactiva
            compensar(perfil.getId());
            throw e;
        }

        // 5. Generar el JWT (y pasar el aviso del correo que mando ms-usuarios).
        //    Sin token si lo creo un ADMINISTRADOR o si falta confirmar el correo.
        AuthResponseDTO respuesta = sinSesion
                ? new AuthResponseDTO(null, null, 0, credencial.getUsuarioId(), credencial.getRol())
                : respuesta(credencial, jti, false);
        respuesta.setAvisoCorreo(perfil.getAvisoCorreo());
        if (!porAdministrador && sinSesion) {
            respuesta.setRequiereVerificarEmail(true);
            respuesta.setEmailEnmascarado(enmascarar(perfil.getEmail()));
            respuesta.setMessage("Tu cuenta ya esta creada. Te mandamos un codigo de 6 digitos a "
                    + enmascarar(perfil.getEmail()) + " para confirmar tu correo; despues ya puedes iniciar sesion.");
        }
        return respuesta;
    }

    /** true si hay que confirmar el correo antes de entrar (null = ms-usuarios viejo, se toma como verificado). */
    private boolean debeVerificar(UsuarioRemotoResponseDTO perfil) {
        return emailObligatorio && Boolean.FALSE.equals(perfil.getEmailVerificado());
    }

    /** Paso 3b del login: correo sin confirmar = 403 EMAIL_NO_VERIFICADO (se guarda en accesos). */
    private void exigirCorreoVerificado(Comprobacion comprobacion, String username, DatosCliente cliente) {
        if (debeVerificar(comprobacion.perfil())) {
            accesoService.registrar(comprobacion.credencial().getUsuarioId(), username,
                    ResultadoAcceso.EMAIL_NO_VERIFICADO, cliente);
            throw new EmailNoVerificadoException("Confirma tu correo: te mandamos un codigo a "
                    + enmascarar(comprobacion.perfil().getEmail()));
        }
    }

    /** ana.torres@chilpancingo.tecnm.mx -> a***@chilpancingo.tecnm.mx (para no mostrar el correo completo). */
    static String enmascarar(String email) {
        if (email == null || !email.contains("@")) {
            return "tu correo";
        }
        return email.charAt(0) + "***" + email.substring(email.indexOf('@'));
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

    /**
     * POST /auth/login. Cada intento (bueno o malo) se guarda en la tabla accesos.
     * Bloqueo: seguridad.intentos-maximos contrasenas incorrectas seguidas bloquean la cuenta
     * seguridad.bloqueo-minutos (429). Mientras este bloqueada no se revisa la contrasena,
     * asi nadie puede seguir adivinando.
     */
    public ResultadoLogin login(LoginRequestDTO dto, DatosCliente cliente) {
        String username = dto.getUsername().trim();
        Comprobacion comprobacion = comprobarCredenciales(username, dto.getPassword(), cliente);
        Credencial credencial = comprobacion.credencial();

        // Contrasena temporal (la puso un ADMINISTRADOR): no hay token hasta que ponga una suya (202)
        if (credencial.isDebeCambiarPassword()) {
            credencial.setIntentosFallidos(0);
            credencialRepository.save(credencial);
            log.info("Login de {} con contrasena temporal: se pide cambiarla", credencial.getUsername());
            return new ResultadoLogin(null, new PasswordTemporalPendienteDTO(true,
                    "Tu contrasena es temporal: un administrador la restablecio. Pon una nueva para entrar."), null);
        }
        exigirCorreoVerificado(comprobacion, username, cliente);
        return abrirOPedirCodigo(credencial, username, cliente);
    }

    /**
     * Resultado de POST /auth/login y de /password/temporal: el token (200), que falta cambiar la contrasena
     * temporal (202) o que falta el codigo de la verificacion en dos pasos (202 con el desafio).
     */
    public record ResultadoLogin(AuthResponseDTO sesion, PasswordTemporalPendienteDTO pendiente,
            DosPasosPendienteDTO dosPasos) {
    }

    /**
     * Contrasena correcta (y correo verificado): si la cuenta tiene 2FA se pide el codigo con un desafio de 5 min;
     * si no, se abre la sesion. El contador de intentos fallidos NO se reinicia aqui: si se reiniciara, quien
     * sepa la contrasena podria probar codigos sin fin volviendo a escribirla.
     */
    private ResultadoLogin abrirOPedirCodigo(Credencial credencial, String username, DatosCliente cliente) {
        if (credencial.isDosPasosActivo()) {
            String desafio = dosPasosService.crearDesafio(credencial);
            return new ResultadoLogin(null, null, new DosPasosPendienteDTO(true, desafio,
                    "Escribe el codigo de 6 digitos de tu app de autenticacion (o uno de tus codigos de respaldo)"));
        }
        return new ResultadoLogin(abrirSesion(credencial, username, cliente, false, ResultadoAcceso.EXITOSO), null, null);
    }

    /**
     * POST /auth/login/dos-pasos (publico): segundo paso con el desafio del login y el codigo.
     * Un codigo malo cuenta como intento fallido (mismo bloqueo que el login); a los 5 con el mismo desafio,
     * el desafio se anula y hay que volver a escribir la contrasena.
     */
    public AuthResponseDTO loginDosPasos(LoginDosPasosRequestDTO dto, DatosCliente cliente) {
        Credencial credencial = dosPasosService.buscarPorDesafio(dto.getDesafio().trim())
                .orElseThrow(() -> new NoAutenticadoException(DESAFIO_VENCIDO));
        String username = credencial.getUsername();
        LocalDateTime ahora = LocalDateTime.now();
        if (dosPasosService.desafioVencido(credencial)) {
            dosPasosService.limpiarDesafio(credencial);
            credencialRepository.save(credencial);
            throw new NoAutenticadoException(DESAFIO_VENCIDO);
        }
        if (credencial.getBloqueadaHasta() != null && credencial.getBloqueadaHasta().isAfter(ahora)) {
            dosPasosService.limpiarDesafio(credencial);
            credencialRepository.save(credencial);
            accesoService.registrar(credencial.getUsuarioId(), username, ResultadoAcceso.CUENTA_BLOQUEADA, cliente);
            throw new CuentaBloqueadaException(mensajeBloqueo(credencial.getBloqueadaHasta()));
        }

        DosPasosService.ResultadoCodigo resultado = dosPasosService.revisarCodigo(credencial, dto.getCodigo());
        if (resultado == DosPasosService.ResultadoCodigo.INCORRECTO) {
            credencial.setDesafioIntentos(credencial.getDesafioIntentos() + 1);
            boolean seBloqueo = sumarIntentoFallido(credencial, ahora, cliente); // tambien guarda
            accesoService.registrar(credencial.getUsuarioId(), username, ResultadoAcceso.DOS_PASOS_INCORRECTO, cliente);
            if (seBloqueo) {
                dosPasosService.limpiarDesafio(credencial);
                credencialRepository.save(credencial);
                throw new CuentaBloqueadaException(mensajeBloqueo(credencial.getBloqueadaHasta()));
            }
            int quedan = DosPasosService.INTENTOS_DESAFIO - credencial.getDesafioIntentos();
            throw new NoAutenticadoException(quedan > 0 ? "Codigo incorrecto" : DESAFIO_VENCIDO);
        }

        dosPasosService.limpiarDesafio(credencial);
        return abrirSesion(credencial, username, cliente, true,
                resultado == DosPasosService.ResultadoCodigo.RESPALDO ? ResultadoAcceso.DOS_PASOS_RESPALDO
                        : ResultadoAcceso.EXITOSO);
    }

    /**
     * POST /auth/login/llave (lo llama LlaveAccesoService cuando la firma de la llave ya es valida).
     * Sin contrasena, pero con las mismas reglas: cuenta bloqueada (429), perfil ACTIVO (403) y correo confirmado.
     * Una llave de acceso cuenta como verificacion en dos pasos (dosPasos=true en el token).
     */
    public AuthResponseDTO entrarConLlave(Credencial credencial, DatosCliente cliente) {
        String username = credencial.getUsername();
        if (credencial.getBloqueadaHasta() != null && credencial.getBloqueadaHasta().isAfter(LocalDateTime.now())) {
            accesoService.registrar(credencial.getUsuarioId(), username, ResultadoAcceso.CUENTA_BLOQUEADA, cliente);
            throw new CuentaBloqueadaException(mensajeBloqueo(credencial.getBloqueadaHasta()));
        }
        Comprobacion comprobacion = revisarPerfil(credencial, username, cliente);
        exigirCorreoVerificado(comprobacion, username, cliente);
        return abrirSesion(credencial, username, cliente, true, ResultadoAcceso.LLAVE_ACCESO);
    }

    private static final String DESAFIO_VENCIDO =
            "El inicio de sesion vencio, vuelve a escribir tu usuario y contrasena";

    /**
     * POST /auth/password/temporal (publico): quien entro con una contrasena temporal pone la suya.
     * Se vuelve a revisar la temporal (con el mismo conteo de intentos y bloqueo del login), la nueva debe
     * cumplir PoliticaPassword y ser distinta, y al final se abre la sesion como en un login normal.
     */
    public ResultadoLogin cambiarPasswordTemporal(PasswordTemporalRequestDTO dto, DatosCliente cliente) {
        String username = dto.getUsername().trim();
        Comprobacion comprobacion = comprobarCredenciales(username, dto.getPasswordActual(), cliente);
        Credencial credencial = comprobacion.credencial();
        if (!credencial.isDebeCambiarPassword()) {
            throw new ValidacionException("Esta cuenta no tiene una contrasena temporal; cambiala en Mi perfil");
        }
        if (passwordEncoder.matches(dto.getPasswordNueva(), credencial.getPasswordHash())) {
            throw new ValidacionException("La contrasena nueva debe ser distinta a la temporal");
        }
        politicaPassword.validar(dto.getPasswordNueva(), credencial.getUsername());
        credencial.setPasswordHash(passwordEncoder.encode(dto.getPasswordNueva()));
        credencial.setDebeCambiarPassword(false);
        credencialRepository.save(credencial);
        log.info("{} cambio su contrasena temporal", credencial.getUsername());
        alertaSeguridadService.passwordCambiada(credencial, cliente); // alerta 2
        // La contrasena ya cambio; si ademas le falta confirmar el correo, primero eso (403)
        exigirCorreoVerificado(comprobacion, username, cliente);
        return abrirOPedirCodigo(credencial, username, cliente);
    }

    /**
     * Pasos 1 a 3 del login: que exista, que no este bloqueada, que la contrasena coincida (si no, suma un intento)
     * y que el perfil este ACTIVO. Devuelve la credencial con el rol al dia y el perfil de ms-usuarios.
     */
    private Comprobacion comprobarCredenciales(String username, String password, DatosCliente cliente) {
        Optional<Credencial> encontrada = credencialRepository.findByUsernameIgnoreCase(username);
        if (encontrada.isEmpty()) {
            // Mismo 401 que una contrasena mala: no se revela si el username existe
            accesoService.registrar(null, username, ResultadoAcceso.USUARIO_INEXISTENTE, cliente);
            throw new NoAutenticadoException(CREDENCIALES_INCORRECTAS);
        }
        Credencial credencial = encontrada.get();
        LocalDateTime ahora = LocalDateTime.now();

        // 1. Si esta bloqueada, ni siquiera se revisa la contrasena
        if (credencial.getBloqueadaHasta() != null && credencial.getBloqueadaHasta().isAfter(ahora)) {
            accesoService.registrar(credencial.getUsuarioId(), username, ResultadoAcceso.CUENTA_BLOQUEADA, cliente);
            throw new CuentaBloqueadaException(mensajeBloqueo(credencial.getBloqueadaHasta()));
        }

        // 2. Contrasena incorrecta: suma un intento y, si llega al maximo, bloquea
        if (!passwordEncoder.matches(password, credencial.getPasswordHash())) {
            boolean seBloqueo = sumarIntentoFallido(credencial, ahora, cliente);
            accesoService.registrar(credencial.getUsuarioId(), username, ResultadoAcceso.PASSWORD_INCORRECTA, cliente);
            if (seBloqueo) {
                throw new CuentaBloqueadaException(mensajeBloqueo(credencial.getBloqueadaHasta()));
            }
            throw new NoAutenticadoException(CREDENCIALES_INCORRECTAS);
        }

        return revisarPerfil(credencial, username, cliente);
    }

    /**
     * Paso 3 del login (tambien con llave de acceso): un usuario INACTIVO en ms-usuarios no puede entrar (403)
     * y el rol se toma del perfil por si un administrador lo cambio.
     */
    private Comprobacion revisarPerfil(Credencial credencial, String username, DatosCliente cliente) {
        UsuarioRemotoResponseDTO perfil;
        try {
            perfil = usuariosClient.buscarPorId(credencial.getUsuarioId());
        } catch (RecursoNoEncontradoException e) {
            throw new NoAutenticadoException("El perfil de esta cuenta ya no existe");
        }
        if ("INACTIVO".equals(perfil.getEstado())) {
            accesoService.registrar(credencial.getUsuarioId(), username, ResultadoAcceso.CUENTA_INACTIVA, cliente);
            throw new SinPermisoException("Tu cuenta esta inactiva, contacta al administrador");
        }

        // Si un administrador cambio el tipo de usuario en ms-usuarios, el rol se actualiza aqui
        if (perfil.getTipoUsuario() != null) {
            credencial.setRol(Rol.valueOf(perfil.getTipoUsuario()));
        }
        // Se sincroniza el SUPER ADMINISTRADOR con ms-usuarios por si cambio
        credencial.setSuperAdministrador(Boolean.TRUE.equals(perfil.getSuperAdministrador()));
        return new Comprobacion(credencial, perfil);
    }

    /** Credencial con la contrasena ya revisada y su perfil de ms-usuarios (para saber si confirmo su correo). */
    private record Comprobacion(Credencial credencial, UsuarioRemotoResponseDTO perfil) {
    }

    /**
     * Paso 4: login correcto. Token nuevo, contador de fallos en 0 e historial.
     * dosPasos: entro con el codigo de la verificacion en dos pasos (va en el token).
     */
    private AuthResponseDTO abrirSesion(Credencial credencial, String username, DatosCliente cliente, boolean dosPasos,
            ResultadoAcceso resultado) {
        LocalDateTime ahora = LocalDateTime.now();
        // Antes de reemplazar la sesion se revisan las alertas 4 y 5
        // (necesitan saber como estaba la sesion anterior y si este lugar ya era conocido)
        alertaSeguridadService.alIniciarSesion(credencial, cliente, ahora);

        // Se borra el conteo de fallos y el bloqueo vencido
        String jti = jwtService.nuevoJti();
        credencial.setTokenActivo(jti);
        credencial.setUltimoAcceso(ahora);
        credencial.setUltimaActividad(ahora);
        credencial.setIntentosFallidos(0);
        credencial.setBloqueadaHasta(null);
        credencialRepository.save(credencial);
        accesoService.registrar(credencial.getUsuarioId(), username, resultado, cliente);
        return respuesta(credencial, jti, dosPasos);
    }

    /**
     * Suma una contrasena incorrecta. Si llega a intentosMaximos, bloquea la cuenta bloqueoMinutos
     * y regresa el contador a 0 (asi, al vencer el bloqueo, vuelve a tener todos sus intentos).
     * Devuelve true si con este intento se bloqueo. intentosMaximos 0 o menos = sin bloqueo.
     */
    private boolean sumarIntentoFallido(Credencial credencial, LocalDateTime ahora, DatosCliente cliente) {
        int intentos = credencial.getIntentosFallidos() + 1;
        boolean seBloqueo = intentosMaximos > 0 && intentos >= intentosMaximos;
        if (seBloqueo) {
            credencial.setBloqueadaHasta(ahora.plusMinutes(bloqueoMinutos));
            credencial.setIntentosFallidos(0);
            log.warn("Cuenta {} bloqueada {} min por {} intentos fallidos", credencial.getUsername(), bloqueoMinutos,
                    intentos);
        } else {
            credencial.setIntentosFallidos(intentos);
        }
        credencialRepository.save(credencial);
        if (seBloqueo) {
            alertaSeguridadService.cuentaBloqueada(credencial, intentos, cliente, ahora); // alerta 1
        }
        return seBloqueo;
    }

    private String mensajeBloqueo(LocalDateTime hasta) {
        return "Tu cuenta esta bloqueada por intentos fallidos, intenta de nuevo a las " + hasta.format(HORA);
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
    public void cambiarPassword(UsuarioAutenticado solicitante, PasswordRequestDTO dto, DatosCliente cliente) {
        Credencial credencial = obtener(solicitante);
        if (!passwordEncoder.matches(dto.getPasswordActual(), credencial.getPasswordHash())) {
            throw new ValidacionException("La contrasena actual no coincide");
        }
        if (passwordEncoder.matches(dto.getPasswordNueva(), credencial.getPasswordHash())) {
            throw new ValidacionException("La contrasena nueva debe ser distinta a la actual");
        }
        politicaPassword.validar(dto.getPasswordNueva(), credencial.getUsername());
        credencial.setPasswordHash(passwordEncoder.encode(dto.getPasswordNueva()));
        credencial.setDebeCambiarPassword(false);
        credencialRepository.save(credencial);
        alertaSeguridadService.passwordCambiada(credencial, cliente); // alerta 2
    }

    /**
     * PUT /auth/admin/usuarios/{usuarioId}/password: un ADMINISTRADOR restablece la contrasena de otra cuenta
     * (la persona la olvido). Ademas: cierra la sesion que tuviera abierta (borra token_activo), le quita el
     * bloqueo por intentos fallidos y le manda la alerta 2 por correo. 404 si esa cuenta no tiene credencial.
     */
    @Transactional
    public void restablecerPassword(Long usuarioId, RestablecerPasswordRequestDTO dto, UsuarioAutenticado solicitante,
            DatosCliente cliente) {
        Credencial credencial = credencialRepository.findByUsuarioId(usuarioId)
                .orElseThrow(() -> new RecursoNoEncontradoException("El usuario " + usuarioId + " no tiene cuenta para iniciar sesion"));
        if (credencial.isSuperAdministrador() && !solicitante.esSuperAdministrador()) {
            throw new SinPermisoException("Solo el super administrador puede restablecer la contrasena del super administrador");
        }
        politicaPassword.validar(dto.getPasswordNueva(), credencial.getUsername());
        credencial.setPasswordHash(passwordEncoder.encode(dto.getPasswordNueva()));
        credencial.setTokenActivo(null);
        credencial.setIntentosFallidos(0);
        credencial.setBloqueadaHasta(null);
        credencial.setDebeCambiarPassword(true); // temporal: la persona la cambia en su siguiente login
        credencialRepository.save(credencial);
        log.info("El administrador {} restablecio la contrasena de la cuenta {}", solicitante.usuarioId(),
                credencial.getUsername());
        alertaSeguridadService.passwordRestablecida(credencial, cliente); // alerta 2
    }

    private Credencial obtener(UsuarioAutenticado solicitante) {
        return credencialRepository.findByUsuarioId(solicitante.usuarioId())
                .orElseThrow(() -> new NoAutenticadoException("La cuenta de este token ya no existe"));
    }

    private AuthResponseDTO respuesta(Credencial credencial, String jti, boolean dosPasos) {
        String rol = credencial.getRol().name();
        String token = jwtService.generar(credencial.getUsername(), credencial.getUsuarioId(), rol, jti, dosPasos,
                credencial.isSuperAdministrador());
        AuthResponseDTO r = new AuthResponseDTO(token, "Bearer", jwtService.getExpiracionSegundos(),
                credencial.getUsuarioId(), credencial.getRol());
        r.setDosPasos(dosPasos);
        // Su rol lo tiene obligatorio y no lo ha activado: el front lo lleva a Mi perfil para activarlo
        // (una llave de acceso tambien cuenta como segundo paso)
        r.setRequiereActivarDosPasos(dosPasosObligatorio.aplica(rol) && !credencial.isDosPasosActivo()
                && llaveAccesoRepository.countByUsuarioId(credencial.getUsuarioId()) == 0);
        return r;
    }
}
