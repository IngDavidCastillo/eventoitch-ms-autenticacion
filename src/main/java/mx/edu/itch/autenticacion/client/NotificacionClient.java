package mx.edu.itch.autenticacion.client;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.client.ServiceInstance;
import org.springframework.cloud.client.discovery.DiscoveryClient;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import mx.edu.itch.autenticacion.dto.NotificacionRequestDTO;
import mx.edu.itch.autenticacion.service.CorreoHtml;

/**
 * Manda las alertas de seguridad por correo a ms-notificaciones (companera), contrato seccion 8.
 *
 * - ms-notificaciones se busca en Eureka por su nombre. Si no esta registrado, no se manda nada.
 * - Va en otro hilo y con tiempo limite: si ms-notificaciones falla, el login (o el cambio de contrasena)
 *   NO falla; solo queda en el log.
 * - ALERTAS_SEGURIDAD=false las apaga.
 */
@Component
public class NotificacionClient {

    /** spring.application.name de ms-notificaciones en Eureka. */
    public static final String SERVICIO = "ms-notificaciones";

    private static final Logger log = LoggerFactory.getLogger(NotificacionClient.class);

    private final ObjectProvider<DiscoveryClient> discovery;
    private final RestClient restClient;
    private final boolean activas;
    private final UsuariosClient usuariosClient;

    public NotificacionClient(ObjectProvider<DiscoveryClient> discovery,
            @Value("${alertas.seguridad:true}") boolean activas, UsuariosClient usuariosClient) {
        this.discovery = discovery;
        this.activas = activas;
        this.usuariosClient = usuariosClient;
        SimpleClientHttpRequestFactory fabrica = new SimpleClientHttpRequestFactory();
        fabrica.setConnectTimeout(Duration.ofSeconds(3));
        fabrica.setReadTimeout(Duration.ofSeconds(5));
        this.restClient = RestClient.builder().requestFactory(fabrica).build();
    }

    /** Manda el correo en segundo plano. Nunca lanza excepcion. */
    public void enviar(Long usuarioId, String titulo, String mensaje) {
        if (!activas || usuarioId == null) {
            return;
        }
        // Las alertas se escriben como texto normal; ms-notificaciones las manda como HTML
        String html = CorreoHtml.desdeTexto(mensaje);
        CompletableFuture.runAsync(() -> enviarAhora(usuarioId, titulo, html));
    }

    /** Igual que enviar(), pero aunque ALERTAS_SEGURIDAD=false (alerta 7: cambios en la verificacion en dos pasos). */
    public void enviarSiempre(Long usuarioId, String titulo, String mensaje) {
        if (usuarioId == null) {
            return;
        }
        String html = CorreoHtml.desdeTexto(mensaje);
        CompletableFuture.runAsync(() -> enviarAhora(usuarioId, titulo, html));
    }

    /**
     * Para los correos de la cuenta (usuario y contrasena temporal, enlace para restablecer): se manda en este
     * mismo hilo y se espera la respuesta, porque el administrador necesita saber si llego.
     * No depende de ALERTAS_SEGURIDAD (no son alertas). Devuelve true si ms-notificaciones respondio 2xx.
     */
    public boolean enviarYEsperar(Long usuarioId, String titulo, String mensaje) {
        return usuarioId != null && enviarAhora(usuarioId, titulo, mensaje);
    }

    private boolean enviarAhora(Long usuarioId, String titulo, String mensaje) {
        Optional<ServiceInstance> destino = instancia();
        if (destino.isEmpty()) {
            log.warn("Correo \"{}\" NO enviado (usuario {}): {} no esta registrado en Eureka", titulo, usuarioId,
                    SERVICIO);
            return false;
        }
        URI url = destino.get().getUri().resolve("/api/v1/notificaciones");
        try {
            restClient.post()
                    .uri(url)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(new NotificacionRequestDTO(usuarioId, titulo, mensaje, "EMAIL", emailDe(usuarioId)))
                    .retrieve()
                    .toBodilessEntity();
            log.info("Correo \"{}\" enviado a {} para el usuario {}", titulo, SERVICIO, usuarioId);
            return true;
        } catch (Exception e) {
            log.warn("Correo \"{}\" NO enviado (usuario {}): {} respondio con error: {}", titulo, usuarioId, SERVICIO,
                    e.getMessage());
            return false;
        }
    }

    /**
     * El email del usuario, pedido a ms-usuarios con la llave interna. Se manda en emailDestino porque
     * ms-notificaciones no puede pedirlo ella misma: GET /api/v1/usuarios/{id} exige token y en estos correos
     * (cuenta nueva, restablecer, alertas) no hay sesion de la persona. Si falla, va null y queda en el log.
     */
    private String emailDe(Long usuarioId) {
        try {
            return usuariosClient.buscarPorId(usuarioId).getEmail();
        } catch (RuntimeException e) {
            log.warn("No se pudo obtener el email del usuario {} para el correo: {}", usuarioId, e.getMessage());
            return null;
        }
    }

    private Optional<ServiceInstance> instancia() {
        try {
            DiscoveryClient cliente = discovery.getIfAvailable();
            if (cliente == null) {
                return Optional.empty();
            }
            List<ServiceInstance> instancias = cliente.getInstances(SERVICIO);
            return instancias == null || instancias.isEmpty() ? Optional.empty() : Optional.of(instancias.get(0));
        } catch (Exception e) {
            log.warn("No se pudo consultar Eureka para {}: {}", SERVICIO, e.getMessage());
            return Optional.empty();
        }
    }
}
