package mx.edu.itch.autenticacion.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.HexFormat;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import mx.edu.itch.autenticacion.client.NotificacionClient;
import mx.edu.itch.autenticacion.config.DatosCliente;
import mx.edu.itch.autenticacion.config.UsuarioAutenticado;
import mx.edu.itch.autenticacion.dto.RestablecerConEnlaceRequestDTO;
import mx.edu.itch.autenticacion.entity.Credencial;
import mx.edu.itch.autenticacion.exception.RecursoNoEncontradoException;
import mx.edu.itch.autenticacion.exception.ServicioNoDisponibleException;
import mx.edu.itch.autenticacion.exception.SinPermisoException;
import mx.edu.itch.autenticacion.exception.ValidacionException;
import mx.edu.itch.autenticacion.repository.CredencialRepository;

/**
 * Restablecer la contrasena con un enlace por correo (lo pide un ADMINISTRADOR, contrato seccion 8).
 * 1. POST /auth/admin/usuarios/{id}/password/enlace: se genera un token al azar, se guarda su huella SHA-256
 *    (nunca el token) con su vencimiento y se manda por correo el enlace FRONT_URL/restablecer?token=...
 * 2. POST /auth/password/restablecer: con el token se pone la contrasena nueva. Un solo uso.
 */
@Service
public class EnlaceRestablecerService {

    private static final Logger log = LoggerFactory.getLogger(EnlaceRestablecerService.class);
    private static final String ENLACE_NO_SIRVE = "El enlace no sirve o ya vencio; pide al administrador que te mande otro";

    private final CredencialRepository credencialRepository;
    private final NotificacionClient notificacionClient;
    private final PasswordEncoder passwordEncoder;
    private final PoliticaPassword politicaPassword;
    private final AlertaSeguridadService alertaSeguridadService;
    private final SecureRandom azar = new SecureRandom();

    /** Cuanto dura el enlace (SEGURIDAD_ENLACE_MINUTOS). */
    private final long minutos;

    /** URL publica del front, donde esta la pantalla /restablecer (FRONT_URL). */
    private final String frontUrl;

    public EnlaceRestablecerService(CredencialRepository credencialRepository, NotificacionClient notificacionClient,
            PasswordEncoder passwordEncoder, PoliticaPassword politicaPassword,
            AlertaSeguridadService alertaSeguridadService,
            @Value("${seguridad.enlace-minutos:15}") long minutos,
            @Value("${front.url:http://localhost:5173}") String frontUrl) {
        this.credencialRepository = credencialRepository;
        this.notificacionClient = notificacionClient;
        this.passwordEncoder = passwordEncoder;
        this.politicaPassword = politicaPassword;
        this.alertaSeguridadService = alertaSeguridadService;
        this.minutos = minutos;
        this.frontUrl = frontUrl.replaceAll("/+$", "");
    }

    /**
     * Manda el enlace por correo. Si ms-notificaciones no lo recibe, el enlace se borra y responde 503 para que
     * el administrador use la otra opcion (ponerle una contrasena temporal). La contrasena actual sigue sirviendo
     * hasta que se use el enlace.
     */
    public void enviar(Long usuarioId, UsuarioAutenticado solicitante) {
        Credencial credencial = credencialRepository.findByUsuarioId(usuarioId)
                .orElseThrow(() -> new RecursoNoEncontradoException(
                        "El usuario " + usuarioId + " no tiene cuenta para iniciar sesion"));
        if (credencial.isSuperAdministrador() && !solicitante.esSuperAdministrador()) {
            throw new SinPermisoException("Solo el super administrador puede restablecer la contrasena del super administrador");
        }
        byte[] bytes = new byte[32];
        azar.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        credencial.setRestablecerHash(huella(token));
        credencial.setRestablecerExpira(LocalDateTime.now().plusMinutes(minutos));
        credencialRepository.save(credencial);

        String enlace = frontUrl + "/restablecer?token=" + token;
        boolean enviado = notificacionClient.enviarYEsperar(credencial.getUsuarioId(),
                "Restablece tu contrasena de EventoITCH",
                // HTML: ms-notificaciones manda el mensaje como HTML, asi el enlace sale clicable
                "<p>Un administrador pidi&oacute; restablecer la contrase&ntilde;a de tu cuenta <b>"
                        + CorreoHtml.escapar(credencial.getUsername()) + "</b>.</p>"
                        + "<p>" + CorreoHtml.enlace(enlace, "Pon tu contrase&ntilde;a nueva aqu&iacute;")
                        + " (vence en " + minutos + " minutos y solo sirve una vez).</p>"
                        + "<p>Si el bot&oacute;n no abre, copia esta direcci&oacute;n en tu navegador:<br>"
                        + CorreoHtml.escapar(enlace) + "</p>"
                        + "<p>Mientras no lo uses, tu contrase&ntilde;a actual sigue igual.</p>"
                        + "<p>Equipo EventoITCH</p>");
        if (!enviado) {
            credencial.setRestablecerHash(null);
            credencial.setRestablecerExpira(null);
            credencialRepository.save(credencial);
            throw new ServicioNoDisponibleException(
                    "No se pudo mandar el correo (ms-notificaciones no respondio). Ponle una contrasena temporal", null);
        }
        log.info("El administrador {} mando enlace para restablecer la contrasena de {}",
                solicitante != null ? solicitante.usuarioId() : null, credencial.getUsername());
    }

    /**
     * Usa el enlace: contrasena nueva (reglas de PoliticaPassword y distinta a la actual), cierra la sesion abierta,
     * quita el bloqueo y la marca de temporal, y manda la alerta 2. 400 si el enlace no sirve.
     */
    public void restablecer(RestablecerConEnlaceRequestDTO dto, DatosCliente cliente) {
        Credencial credencial = credencialRepository.findByRestablecerHash(huella(dto.getToken()))
                .orElseThrow(() -> new ValidacionException(ENLACE_NO_SIRVE));
        if (credencial.getRestablecerExpira() == null || credencial.getRestablecerExpira().isBefore(LocalDateTime.now())) {
            throw new ValidacionException(ENLACE_NO_SIRVE);
        }
        if (passwordEncoder.matches(dto.getPasswordNueva(), credencial.getPasswordHash())) {
            throw new ValidacionException("La contrasena nueva debe ser distinta a la actual");
        }
        politicaPassword.validar(dto.getPasswordNueva(), credencial.getUsername());
        credencial.setPasswordHash(passwordEncoder.encode(dto.getPasswordNueva()));
        credencial.setRestablecerHash(null); // un solo uso
        credencial.setRestablecerExpira(null);
        credencial.setDebeCambiarPassword(false);
        credencial.setTokenActivo(null);
        credencial.setIntentosFallidos(0);
        credencial.setBloqueadaHasta(null);
        credencialRepository.save(credencial);
        log.info("Contrasena restablecida con enlace para {}", credencial.getUsername());
        alertaSeguridadService.passwordCambiada(credencial, cliente); // alerta 2
    }

    static String huella(String token) {
        try {
            byte[] h = MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(h);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public long getMinutos() {
        return minutos;
    }
}
