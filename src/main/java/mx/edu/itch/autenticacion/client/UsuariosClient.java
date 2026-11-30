package mx.edu.itch.autenticacion.client;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;

import mx.edu.itch.autenticacion.dto.UsuarioRemotoRequestDTO;
import mx.edu.itch.autenticacion.dto.UsuarioRemotoResponseDTO;
import mx.edu.itch.autenticacion.exception.ConflictoException;
import mx.edu.itch.autenticacion.exception.RecursoNoEncontradoException;
import mx.edu.itch.autenticacion.exception.ServicioNoDisponibleException;
import mx.edu.itch.autenticacion.exception.ValidacionException;

/**
 * Unico lugar donde se llama a ms-usuarios (contrato, secciones 3 y 8).
 * Todas las llamadas llevan el header X-Api-Key-Interna, porque en el registro todavia no hay token.
 */
@Component
public class UsuariosClient {

    private static final String HEADER_LLAVE = "X-Api-Key-Interna";
    private static final String NO_RESPONDE = "El servicio de usuarios no respondio, intenta mas tarde";

    private final RestClient restClient;

    public UsuariosClient(@Value("${usuarios.url}") String usuariosUrl,
            @Value("${internal.api-key}") String llaveInterna) {
        if (llaveInterna == null || llaveInterna.isBlank()) {
            throw new IllegalStateException("Falta la variable de entorno INTERNAL_API_KEY");
        }
        // Tiempos limite: si ms-usuarios esta dormido (plan gratuito) no nos quedamos esperando para siempre
        HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
        JdkClientHttpRequestFactory fabrica = new JdkClientHttpRequestFactory(http);
        fabrica.setReadTimeout(Duration.ofSeconds(30));

        this.restClient = RestClient.builder()
                .baseUrl(usuariosUrl)
                .requestFactory(fabrica)
                .defaultHeader(HEADER_LLAVE, llaveInterna)
                .build();
    }

    /** POST /api/v1/usuarios. Reenvia el 400 y el 409 de ms-usuarios tal cual. */
    public UsuarioRemotoResponseDTO crear(UsuarioRemotoRequestDTO perfil) {
        try {
            return restClient.post()
                    .uri("/api/v1/usuarios")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(perfil)
                    .retrieve()
                    .body(UsuarioRemotoResponseDTO.class);
        } catch (RestClientResponseException e) {
            throw traducirError(e);
        } catch (RestClientException e) {
            throw new ServicioNoDisponibleException(NO_RESPONDE, e);
        }
    }

    /** GET /api/v1/usuarios/{id}. Se usa en el login para revisar el estado y el tipo de usuario. */
    public UsuarioRemotoResponseDTO buscarPorId(Long id) {
        try {
            return restClient.get()
                    .uri("/api/v1/usuarios/{id}", id)
                    .retrieve()
                    .body(UsuarioRemotoResponseDTO.class);
        } catch (RestClientResponseException e) {
            throw traducirError(e);
        } catch (RestClientException e) {
            throw new ServicioNoDisponibleException(NO_RESPONDE, e);
        }
    }

    /** GET /api/v1/usuarios?tipo=...&estado=ACTIVO. Se usa al arrancar para saber si ya hay un ADMINISTRADOR. */
    public List<UsuarioRemotoResponseDTO> listarActivosPorTipo(String tipo) {
        try {
            UsuarioRemotoResponseDTO[] usuarios = restClient.get()
                    .uri("/api/v1/usuarios?tipo={tipo}&estado=ACTIVO", tipo)
                    .retrieve()
                    .body(UsuarioRemotoResponseDTO[].class);
            return usuarios == null ? List.of() : List.of(usuarios);
        } catch (RestClientResponseException e) {
            throw traducirError(e);
        } catch (RestClientException e) {
            throw new ServicioNoDisponibleException(NO_RESPONDE, e);
        }
    }

    /** PATCH /api/v1/usuarios/{id}/super-administrador: designa al SUPER ADMINISTRADOR (al arrancar). */
    public void marcarSuperAdministrador(Long id) {
        try {
            restClient.patch()
                    .uri("/api/v1/usuarios/{id}/super-administrador", id)
                    .retrieve()
                    .toBodilessEntity();
        } catch (RestClientResponseException e) {
            throw traducirError(e);
        } catch (RestClientException e) {
            throw new ServicioNoDisponibleException(NO_RESPONDE, e);
        }
    }

    /**
     * DELETE /api/v1/usuarios/{id}: deja el perfil INACTIVO (borrado logico).
     * Compensacion cuando falla guardar la credencial (paso 4 del registro).
     */
    public void eliminar(Long id) {
        try {
            restClient.delete()
                    .uri("/api/v1/usuarios/{id}", id)
                    .retrieve()
                    .toBodilessEntity();
        } catch (RestClientResponseException e) {
            throw traducirError(e);
        } catch (RestClientException e) {
            throw new ServicioNoDisponibleException(NO_RESPONDE, e);
        }
    }

    /** Convierte la respuesta de error de ms-usuarios en nuestras excepciones, conservando su mensaje. */
    @SuppressWarnings("unchecked")
    private RuntimeException traducirError(RestClientResponseException e) {
        HttpStatusCode status = e.getStatusCode();
        String mensaje = null;
        List<String> detalles = List.of();
        try {
            Map<String, Object> cuerpo = e.getResponseBodyAs(Map.class);
            if (cuerpo != null) {
                mensaje = (String) cuerpo.get("message");
                if (cuerpo.get("detalles") instanceof List<?> lista) {
                    detalles = lista.stream().map(String::valueOf).toList();
                }
            }
        } catch (RuntimeException ignorada) {
            // El cuerpo no era el JSON de error del contrato; se usa un mensaje generico
        }

        return switch (status.value()) {
            case 400 -> new ValidacionException(mensaje != null ? mensaje : "Datos del perfil invalidos", detalles);
            case 404 -> new RecursoNoEncontradoException(mensaje != null ? mensaje : "El usuario no existe en ms-usuarios");
            case 409 -> new ConflictoException(mensaje != null ? mensaje : "El usuario ya existe");
            // 401/403 aqui significan que la llave interna esta mal configurada; 5xx que ms-usuarios fallo
            default -> new ServicioNoDisponibleException(
                    "El servicio de usuarios respondio con error " + status.value(), e);
        };
    }
}
