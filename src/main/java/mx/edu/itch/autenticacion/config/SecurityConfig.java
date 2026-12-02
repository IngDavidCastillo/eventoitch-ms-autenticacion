package mx.edu.itch.autenticacion.config;

import java.io.IOException;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import mx.edu.itch.autenticacion.dto.ErrorResponseDTO;

/**
 * Reglas de seguridad de ms-autenticacion (contrato, secciones 5 y 8).
 * Sin sesiones: el login devuelve un JWT y las demas rutas lo piden en el header Authorization.
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http, JwtService jwtService, DosPasosObligatorio dosPasos)
            throws Exception {
        http
            .cors(Customizer.withDefaults()) // usa el CorsConfigurationSource de CorsConfig
            .csrf(AbstractHttpConfigurer::disable)
            .httpBasic(AbstractHttpConfigurer::disable)
            .formLogin(AbstractHttpConfigurer::disable)
            .logout(AbstractHttpConfigurer::disable)
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .exceptionHandling(e -> e
                .authenticationEntryPoint(noAutenticado())
                .accessDeniedHandler(sinPermiso(dosPasos)))
            .authorizeHttpRequests(auth -> auth
                // Publico
                // Swagger (documentacion de la API): publico; se apaga con SWAGGER_HABILITADO=false
                .requestMatchers("/swagger-ui.html", "/swagger-ui/**", "/v3/api-docs", "/v3/api-docs/**").permitAll()
                .requestMatchers("/actuator/health", "/actuator/health/**", "/error").permitAll()
                .requestMatchers(HttpMethod.POST, "/api/v1/auth/registro", "/api/v1/auth/login", "/api/v1/auth/login/dos-pasos", "/api/v1/auth/login/llave", "/api/v1/auth/login/llave/opciones", "/api/v1/auth/password/temporal", "/api/v1/auth/password/restablecer", "/api/v1/auth/credencial/verificar").permitAll()
                // QR de identidad de otra cuenta: solo ADMINISTRADOR
                .requestMatchers(HttpMethod.GET, "/api/v1/auth/admin/usuarios/*/credencial/qr").hasRole("ADMINISTRADOR")
                // Crear cuentas de cualquier rol: solo ADMINISTRADOR
                .requestMatchers(HttpMethod.POST, "/api/v1/auth/admin/registro").hasRole("ADMINISTRADOR")
                // Restablecer la contrasena de otra cuenta: solo ADMINISTRADOR
                .requestMatchers(HttpMethod.PUT, "/api/v1/auth/admin/usuarios/*/password").hasRole("ADMINISTRADOR")
                .requestMatchers(HttpMethod.POST, "/api/v1/auth/admin/usuarios/*/password/enlace").hasRole("ADMINISTRADOR")
                // Quitar la verificacion en dos pasos a otra cuenta: solo ADMINISTRADOR
                .requestMatchers(HttpMethod.DELETE, "/api/v1/auth/admin/usuarios/*/dos-pasos").hasRole("ADMINISTRADOR")
                // logout, validar y password: cualquier autenticado
                .anyRequest().authenticated())
            .addFilterBefore(new JwtAuthFilter(jwtService, dosPasos), UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }

    /** BCrypt para las contrasenas (contrato, seccion 8). */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    /**
     * El login se hace a mano en AuthService (no con el formulario de Spring).
     * Declararlo evita que Spring genere el "Using generated security password".
     */
    @Bean
    public UserDetailsService userDetailsService() {
        return username -> {
            throw new UsernameNotFoundException("El login se hace en POST /api/v1/auth/login");
        };
    }

    /** 401: falta el token, expiro o es invalido. */
    private AuthenticationEntryPoint noAutenticado() {
        return (request, response, ex) -> {
            Object motivo = request.getAttribute(JwtAuthFilter.ATRIBUTO_ERROR);
            String mensaje = motivo != null ? motivo.toString() : "Falta el token de autenticacion";
            escribirError(request, response, 401, "NO_AUTENTICADO", mensaje);
        };
    }

    /** 403: el token es valido pero el rol no tiene acceso. */
    /**
     * 403: el token es valido pero el rol no tiene acceso. Si es un rol con 2FA obligatorio que entro sin el codigo,
     * se dice que falta activarlo (DOS_PASOS_REQUERIDO), para que el front lo lleve a Mi perfil.
     */
    private AccessDeniedHandler sinPermiso(DosPasosObligatorio dosPasos) {
        return (request, response, ex) -> {
            Authentication quien = SecurityContextHolder.getContext().getAuthentication();
            if (quien != null && quien.getPrincipal() instanceof UsuarioAutenticado u
                    && dosPasos.pendiente(u.rol(), u.dosPasos())) {
                escribirError(request, response, 403, "DOS_PASOS_REQUERIDO", DosPasosObligatorio.MENSAJE);
                return;
            }
            escribirError(request, response, 403, "SIN_PERMISO", "Tu rol no tiene acceso a esta accion");
        };
    }

    private static void escribirError(HttpServletRequest request, HttpServletResponse response,
            int status, String error, String mensaje) throws IOException {
        ErrorResponseDTO cuerpo = new ErrorResponseDTO(status, error, mensaje, request.getRequestURI(), null);
        response.setStatus(status);
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write(cuerpo.toJson());
    }
}
