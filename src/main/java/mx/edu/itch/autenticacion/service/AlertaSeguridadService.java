package mx.edu.itch.autenticacion.service;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import lombok.RequiredArgsConstructor;
import mx.edu.itch.autenticacion.client.NotificacionClient;
import mx.edu.itch.autenticacion.client.UsuariosClient;
import mx.edu.itch.autenticacion.config.DatosCliente;
import mx.edu.itch.autenticacion.dto.UsuarioRemotoResponseDTO;
import mx.edu.itch.autenticacion.entity.Acceso;
import mx.edu.itch.autenticacion.entity.Credencial;
import mx.edu.itch.autenticacion.entity.ResultadoAcceso;
import mx.edu.itch.autenticacion.entity.Rol;
import mx.edu.itch.autenticacion.repository.AccesoRepository;

/**
 * Decide cuando mandar una alerta de seguridad y arma el texto del correo
 * (contrato, seccion 8, alertas 1, 2, 4, 5 y 6). El envio lo hace NotificacionClient.
 */
@Service
@RequiredArgsConstructor
public class AlertaSeguridadService {

    private static final DateTimeFormatter FECHA_HORA =
            DateTimeFormatter.ofPattern("dd/MM/yyyy 'a las' HH:mm", Locale.of("es", "MX"));
    private static final DateTimeFormatter HORA = DateTimeFormatter.ofPattern("HH:mm");
    private static final String FIRMA = "\n\nSi no fuiste tú, cambia tu contraseña o avisa al administrador.\n\nEquipo EventoITCH";

    private static final Logger log = LoggerFactory.getLogger(AlertaSeguridadService.class);

    private final NotificacionClient notificacionClient;
    private final AccesoRepository accesoRepository;
    private final UsuariosClient usuariosClient;

    /** Para la alerta 5: una sesion usada en estas horas se considera "abierta" (dura lo mismo que el JWT). */
    @Value("${jwt.expiracion-segundos:28800}")
    private long expiracionSegundos;

    /** Alerta 1: la cuenta se acaba de bloquear por intentos fallidos. */
    public void cuentaBloqueada(Credencial credencial, int intentos, DatosCliente cliente, LocalDateTime ahora) {
        notificacionClient.enviar(credencial.getUsuarioId(), "Alerta de seguridad: intentos fallidos en tu cuenta",
                "Alguien intentó entrar a tu cuenta " + credencial.getUsername() + " " + intentos
                        + " veces seguidas con una contraseña incorrecta.\n\n"
                        + "Último intento: " + ahora.format(FECHA_HORA) + "\n" + lugar(cliente) + "\n\n"
                        + "Por seguridad, tu cuenta quedó bloqueada hasta las "
                        + credencial.getBloqueadaHasta().format(HORA) + "." + FIRMA);
    }

    /** Alerta 2: se cambio la contrasena. */
    /**
     * Alerta 7: cambio en la verificacion en dos pasos (activada, desactivada, quitada por un administrador o
     * codigos de respaldo nuevos). Se manda aunque ALERTAS_SEGURIDAD=false.
     */
    public void dosPasos(Credencial credencial, String que, DatosCliente cliente) {
        notificacionClient.enviarSiempre(credencial.getUsuarioId(), "Alerta de seguridad: verificación en dos pasos",
                "En tu cuenta " + credencial.getUsername() + " " + que + " el "
                        + LocalDateTime.now().format(FECHA_HORA) + ".\n" + (cliente != null ? lugar(cliente) : "") + FIRMA);
    }

    public void passwordCambiada(Credencial credencial, DatosCliente cliente) {
        notificacionClient.enviar(credencial.getUsuarioId(), "Alerta de seguridad: tu contraseña cambió",
                "La contraseña de tu cuenta " + credencial.getUsername() + " se cambió el "
                        + LocalDateTime.now().format(FECHA_HORA) + ".\n" + lugar(cliente) + FIRMA);
    }

    /** Alerta 2 (variante): un administrador restablecio la contrasena. */
    public void passwordRestablecida(Credencial credencial, DatosCliente cliente) {
        notificacionClient.enviar(credencial.getUsuarioId(), "Alerta de seguridad: tu contraseña fue restablecida",
                "Un administrador restableció la contraseña de tu cuenta " + credencial.getUsername() + " el "
                        + LocalDateTime.now().format(FECHA_HORA) + ".\n" + lugar(cliente) + "\n\n"
                        + "Pídele la contraseña temporal al administrador. Por seguridad se cerró la sesión que tenías abierta;"
                        + " al entrar, el sistema te pedirá poner una que solo tú sepas." + FIRMA);
    }

    /**
     * Alertas 4 y 5, al iniciar sesion. Se llama ANTES de guardar el login nuevo (necesita saber como estaba
     * la sesion anterior). Si aplican las dos, se manda un solo correo (el de sesion reemplazada).
     */
    public void alIniciarSesion(Credencial credencial, DatosCliente cliente, LocalDateTime ahora) {
        Long usuarioId = credencial.getUsuarioId();
        Optional<Acceso> anterior = accesoRepository
                .findFirstByUsuarioIdAndResultadoOrderByFechaDesc(usuarioId, ResultadoAcceso.EXITOSO);
        if (anterior.isEmpty()) {
            return; // primer login de la cuenta: no se avisa
        }

        // 5. Habia una sesion abierta y usada hace poco, desde otro lugar: esa sesion se va a cerrar
        LocalDateTime ultimoUso = credencial.getUltimaActividad() != null ? credencial.getUltimaActividad()
                : credencial.getUltimoAcceso();
        boolean sesionAbierta = credencial.getTokenActivo() != null && ultimoUso != null
                && ultimoUso.plusSeconds(expiracionSegundos).isAfter(ahora);
        if (sesionAbierta && !mismoLugar(anterior.get(), cliente)) {
            notificacionClient.enviar(usuarioId, "Alerta de seguridad: se inició sesión con tu cuenta en otro lugar",
                    "Se inició sesión con tu cuenta " + credencial.getUsername() + " el " + ahora.format(FECHA_HORA)
                            + ".\n" + lugar(cliente) + "\n\n"
                            + "Por eso se cerró la sesión que tenías abierta (" + describir(anterior.get().getNavegador())
                            + ", IP " + texto(anterior.get().getIp()) + "). Solo se permite una sesión a la vez." + FIRMA);
            return;
        }

        // 4. Primera vez que esta cuenta entra desde esta IP y este navegador
        boolean conocido = accesoRepository.existsByUsuarioIdAndResultadoAndIpAndNavegador(usuarioId,
                ResultadoAcceso.EXITOSO, cliente.ip(), cliente.navegador());
        if (!conocido) {
            notificacionClient.enviar(usuarioId, "Alerta de seguridad: nuevo inicio de sesión",
                    "Se inició sesión con tu cuenta " + credencial.getUsername()
                            + " desde un dispositivo o lugar que no habías usado.\n\n"
                            + "Fecha: " + ahora.format(FECHA_HORA) + "\n" + lugar(cliente) + FIRMA);
        }
    }

    /** Alerta 6: se creo una cuenta ADMINISTRADOR; se avisa a los demas administradores. */
    public void nuevoAdministrador(Long nuevoUsuarioId, String nuevoUsername, Long creadoPor) {
        String mensaje = "Se creó una nueva cuenta de ADMINISTRADOR en EventoITCH: " + nuevoUsername + " (usuario "
                + nuevoUsuarioId + "), el " + LocalDateTime.now().format(FECHA_HORA) + ".\n"
                + (creadoPor != null ? "La creó el usuario " + creadoPor + ".\n" : "")
                + "\nSi nadie del equipo la autorizó, revísala en la sección Usuarios.\n\nEquipo EventoITCH";
        // Los administradores ACTIVOS se le piden a ms-usuarios (llave interna). Si no responde, no se avisa.
        List<UsuarioRemotoResponseDTO> admins;
        try {
            admins = usuariosClient.listarActivosPorTipo(Rol.ADMINISTRADOR.name());
        } catch (RuntimeException e) {
            log.warn("Alerta de nuevo administrador NO enviada: no se pudo pedir la lista a ms-usuarios: {}",
                    e.getMessage());
            return;
        }
        admins.stream()
                .map(UsuarioRemotoResponseDTO::getId)
                .filter(id -> id != null && !id.equals(nuevoUsuarioId))
                .forEach(id -> notificacionClient.enviar(id, "Alerta de seguridad: nuevo administrador", mensaje));
    }

    private static boolean mismoLugar(Acceso acceso, DatosCliente cliente) {
        return Objects.equals(acceso.getIp(), cliente.ip())
                && Objects.equals(acceso.getNavegador(), cliente.navegador());
    }

    private static String lugar(DatosCliente cliente) {
        if (cliente == null) {
            return "";
        }
        return "Desde: " + describir(cliente.navegador()) + ", IP " + texto(cliente.ip());
    }

    private static String texto(String valor) {
        return valor == null ? "desconocida" : valor;
    }

    /** Convierte el User-Agent en algo legible, por ejemplo "Chrome en Windows". */
    static String describir(String userAgent) {
        if (userAgent == null) {
            return "navegador desconocido";
        }
        String ua = userAgent.toLowerCase(Locale.ROOT);
        String navegador = ua.contains("edg/") ? "Edge"
                : ua.contains("opr/") || ua.contains("opera") ? "Opera"
                : ua.contains("firefox/") ? "Firefox"
                : ua.contains("chrome/") ? "Chrome"
                : ua.contains("safari/") ? "Safari"
                : ua.contains("postman") ? "Postman"
                : "otro navegador";
        String sistema = ua.contains("android") ? "Android"
                : ua.contains("iphone") || ua.contains("ipad") ? "iPhone/iPad"
                : ua.contains("windows") ? "Windows"
                : ua.contains("mac os") ? "Mac"
                : ua.contains("linux") ? "Linux"
                : null;
        return sistema == null ? navegador : navegador + " en " + sistema;
    }
}
