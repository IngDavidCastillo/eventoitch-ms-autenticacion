package mx.edu.itch.autenticacion.config;

import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.UUID;

import javax.crypto.SecretKey;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.security.Keys;
import lombok.Getter;

/**
 * Crea y valida los JWT de EventoITCH (contrato, seccion 5): HS256, 8 horas,
 * claims sub, usuarioId, rol, iat, exp, mas jti para poder cerrar la sesion.
 */
@Component
public class JwtService {

    private final SecretKey llave;

    @Getter
    private final long expiracionSegundos;

    public JwtService(@Value("${jwt.secret}") String secreto,
            @Value("${jwt.expiracion-segundos:28800}") long expiracionSegundos) {
        if (secreto == null || secreto.length() < 32) {
            throw new IllegalStateException("JWT_SECRET debe tener al menos 32 caracteres");
        }
        this.llave = Keys.hmacShaKeyFor(secreto.getBytes(StandardCharsets.UTF_8));
        this.expiracionSegundos = expiracionSegundos;
    }

    /** Genera un identificador nuevo para el token (se guarda en token_activo). */
    public String nuevoJti() {
        return UUID.randomUUID().toString();
    }

    public String generar(String username, Long usuarioId, String rol, String jti) {
        return generar(username, usuarioId, rol, jti, false);
    }

    /** dosPasos: la sesion entro con el codigo de la verificacion en dos pasos (claim "dosPasos", seccion 5). */
    public String generar(String username, Long usuarioId, String rol, String jti, boolean dosPasos) {
        return generar(username, usuarioId, rol, jti, dosPasos, false);
    }

    /** superAdmin: la cuenta es el SUPER ADMINISTRADOR (claim "superAdmin", 26-nov-2026). */
    public String generar(String username, Long usuarioId, String rol, String jti, boolean dosPasos,
            boolean superAdmin) {
        long ahora = System.currentTimeMillis();
        return Jwts.builder()
                .id(jti)
                .subject(username)
                .claim("usuarioId", usuarioId)
                .claim("rol", rol)
                .claim("dosPasos", dosPasos)
                .claim("superAdmin", superAdmin)
                .issuedAt(new Date(ahora))
                .expiration(new Date(ahora + expiracionSegundos * 1000))
                .signWith(llave, Jwts.SIG.HS256)
                .compact();
    }

    /**
     * Revisa firma y expiracion, y saca los claims del contrato.
     *
     * @throws JwtException si el token es invalido o ya expiro
     */
    public UsuarioAutenticado validar(String token) {
        Claims claims = Jwts.parser()
                .verifyWith(llave)
                .build()
                .parseSignedClaims(token)
                .getPayload();

        String username = claims.getSubject();
        Number usuarioId = claims.get("usuarioId", Number.class);
        String rol = claims.get("rol", String.class);

        if (username == null || usuarioId == null || rol == null) {
            throw new MalformedJwtException("Al token le faltan claims (sub, usuarioId o rol)");
        }
        // Los tokens de antes no traen el claim: cuentan como sin verificacion en dos pasos
        boolean dosPasos = Boolean.TRUE.equals(claims.get("dosPasos", Boolean.class));
        boolean superAdmin = Boolean.TRUE.equals(claims.get("superAdmin", Boolean.class));
        return new UsuarioAutenticado(usuarioId.longValue(), username, rol, claims.getId(), dosPasos, superAdmin);
    }
}
