package mx.edu.itch.autenticacion.config;

import java.io.IOException;
import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import mx.edu.itch.autenticacion.dto.ErrorResponseDTO;

/**
 * Limite de peticiones por IP en las rutas publicas (contrato, seccion 8, "Limite por IP"):
 * login (60 por minuto) y registro (60 por hora; en la escuela muchos comparten la misma IP publica). Si se pasa, responde 429 DEMASIADAS_PETICIONES
 * con el header Retry-After (segundos que faltan) y no llega al controller.
 *
 * La IP es la de la conexion. Solo si CONFIAR_PROXY=true (cuando hay un Gateway o proxy delante) se usa el primer
 * valor de X-Forwarded-For; si no, cualquiera podria inventarse ese header para saltarse el limite.
 */
@Component
public class LimiteIpFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(LimiteIpFilter.class);

    private record Regla(String nombre, String ruta, int maximo, long ventanaSegundos) {
    }

    private final LimitadorPorIp limitador;
    private final boolean activo;
    private final boolean confiarProxy;
    private final List<Regla> reglas;

    public LimiteIpFilter(LimitadorPorIp limitador,
            @Value("${seguridad.limite-ip.activo:true}") boolean activo,
            @Value("${seguridad.limite-ip.confiar-proxy:false}") boolean confiarProxy,
            @Value("${seguridad.limite-ip.login-por-minuto:60}") int loginPorMinuto,
            @Value("${seguridad.limite-ip.registro-por-hora:60}") int registroPorHora) {
        this.limitador = limitador;
        this.activo = activo;
        this.confiarProxy = confiarProxy;
        this.reglas = List.of(
                new Regla("login", "/api/v1/auth/login", loginPorMinuto, 60),
                // El codigo de la verificacion en dos pasos tambien se adivina a lo loco: mismo limite que el login
                new Regla("dos-pasos", "/api/v1/auth/login/dos-pasos", loginPorMinuto, 60),
                // Entrar con llave de acceso: mismo limite que el login
                new Regla("llave", "/api/v1/auth/login/llave", loginPorMinuto, 60),
                new Regla("llave-opciones", "/api/v1/auth/login/llave/opciones", loginPorMinuto, 60),
                // Cambiar la contrasena temporal tambien revisa una contrasena: mismo limite que el login
                new Regla("password-temporal", "/api/v1/auth/password/temporal", loginPorMinuto, 60),
                // El token del enlace es largo y al azar; esto solo frena a quien lo intente adivinar a lo loco
                new Regla("restablecer", "/api/v1/auth/password/restablecer", 20, 900),
                new Regla("registro", "/api/v1/auth/registro", registroPorHora, 3600),
                // Verificar un QR de credencial es publico: se limita para que nadie lo use para barrer cuentas
                new Regla("credencial-verificar", "/api/v1/auth/credencial/verificar", loginPorMinuto, 60));
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !activo || !"POST".equals(request.getMethod());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String ruta = request.getRequestURI();
        for (Regla regla : reglas) {
            if (regla.ruta().equals(ruta) && regla.maximo() > 0) {
                String ip = ip(request);
                long espera = limitador.intentar(regla.nombre() + "|" + ip, regla.maximo(), regla.ventanaSegundos());
                if (espera > 0) {
                    log.warn("Limite por IP: {} hizo mas de {} peticiones de {} en {} s", ip, regla.maximo(),
                            regla.nombre(), regla.ventanaSegundos());
                    responder429(request, response, espera);
                    return;
                }
            }
        }
        chain.doFilter(request, response);
    }

    private String ip(HttpServletRequest request) {
        if (confiarProxy) {
            String reenviada = request.getHeader("X-Forwarded-For");
            if (reenviada != null && !reenviada.isBlank()) {
                return reenviada.split(",")[0].trim();
            }
        }
        return request.getRemoteAddr();
    }

    private static void responder429(HttpServletRequest request, HttpServletResponse response, long espera)
            throws IOException {
        String mensaje = "Demasiados intentos desde tu red, espera " + (espera >= 120 ? (espera + 59) / 60 + " minutos"
                : espera + " segundos") + " e intenta de nuevo";
        ErrorResponseDTO cuerpo = new ErrorResponseDTO(429, "DEMASIADAS_PETICIONES", mensaje, request.getRequestURI(), null);
        response.setStatus(429);
        response.setHeader("Retry-After", String.valueOf(espera));
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write(cuerpo.toJson());
    }
}
