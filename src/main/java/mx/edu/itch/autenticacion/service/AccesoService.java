package mx.edu.itch.autenticacion.service;

import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

import lombok.RequiredArgsConstructor;
import mx.edu.itch.autenticacion.config.DatosCliente;
import mx.edu.itch.autenticacion.dto.AccesoResponseDTO;
import mx.edu.itch.autenticacion.entity.Acceso;
import mx.edu.itch.autenticacion.entity.ResultadoAcceso;
import mx.edu.itch.autenticacion.repository.AccesoRepository;

/**
 * Guarda cada intento de login en la tabla accesos (contrato, seccion 8).
 * Si guardar el historial falla, el login NO falla: solo se registra en el log.
 */
@Service
@RequiredArgsConstructor
public class AccesoService {

    private static final Logger log = LoggerFactory.getLogger(AccesoService.class);

    private final AccesoRepository accesoRepository;

    /** Maximo de renglones que puede pedir GET /auth/accesos. */
    public static final int LIMITE_MAXIMO = 50;

    /** GET /auth/accesos: los ultimos accesos del usuario del token, mas recientes primero. */
    public List<AccesoResponseDTO> ultimos(Long usuarioId, int limite) {
        int tamano = Math.max(1, Math.min(limite, LIMITE_MAXIMO));
        return accesoRepository.findByUsuarioIdOrderByFechaDesc(usuarioId, PageRequest.of(0, tamano)).stream()
                .map(a -> new AccesoResponseDTO(a.getFecha(), a.getResultado(), a.getIp(), a.getNavegador(),
                        AlertaSeguridadService.describir(a.getNavegador())))
                .toList();
    }

    public void registrar(Long usuarioId, String username, ResultadoAcceso resultado, DatosCliente cliente) {
        try {
            Acceso acceso = new Acceso();
            acceso.setUsuarioId(usuarioId);
            acceso.setUsername(username.length() > 120 ? username.substring(0, 120) : username);
            acceso.setResultado(resultado);
            if (cliente != null) {
                acceso.setIp(cliente.ip());
                acceso.setNavegador(cliente.navegador());
            }
            accesoRepository.save(acceso);
        } catch (RuntimeException e) {
            log.warn("No se pudo guardar el acceso {} de {}: {}", resultado, username, e.getMessage());
        }
    }
}
