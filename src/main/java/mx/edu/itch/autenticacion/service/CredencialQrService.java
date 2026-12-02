package mx.edu.itch.autenticacion.service;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import mx.edu.itch.autenticacion.client.UsuariosClient;
import mx.edu.itch.autenticacion.dto.CredencialQrDTOs.CodigoQrDTO;
import mx.edu.itch.autenticacion.dto.CredencialQrDTOs.PersonaQrDTO;
import mx.edu.itch.autenticacion.dto.CredencialQrDTOs.VerificacionQrDTO;
import mx.edu.itch.autenticacion.dto.UsuarioRemotoResponseDTO;
import mx.edu.itch.autenticacion.exception.RecursoNoEncontradoException;

/**
 * QR de identidad de la credencial digital.
 *
 * El codigo es "usuarioId.vence.firma": vence = segundos epoch, firma = HMAC-SHA256 de "usuarioId.vence"
 * recortada a 16 bytes (base64url). Es corto para que el QR salga grande y facil de leer.
 * La llave NO es la del JWT: se deriva de JWT_SECRET con la etiqueta "credencial-qr", asi que este codigo
 * no sirve como token de sesion en ningun micro, y un token de sesion no sirve como codigo de credencial.
 * Dura poco (2 minutos por defecto) para que una captura de pantalla deje de servir enseguida.
 */
@Service
public class CredencialQrService {

    private static final int BYTES_FIRMA = 16;

    private final byte[] llave;
    private final long vigenciaSegundos;
    private final UsuariosClient usuariosClient;
    private final Clock reloj;

    @Autowired
    public CredencialQrService(@Value("${jwt.secret}") String secreto,
            @Value("${credencial.qr.vigencia-segundos:120}") long vigenciaSegundos, UsuariosClient usuariosClient) {
        this(secreto, vigenciaSegundos, usuariosClient, Clock.systemUTC());
    }

    CredencialQrService(String secreto, long vigenciaSegundos, UsuariosClient usuariosClient, Clock reloj) {
        this.llave = hmac(secreto.getBytes(StandardCharsets.UTF_8), "credencial-qr");
        this.vigenciaSegundos = Math.max(30, vigenciaSegundos);
        this.usuariosClient = usuariosClient;
        this.reloj = reloj;
    }

    /** Codigo nuevo para el usuario. El perfil debe existir en ms-usuarios (404 si no). */
    public CodigoQrDTO emitir(Long usuarioId) {
        UsuarioRemotoResponseDTO perfil = usuariosClient.buscarPorId(usuarioId);
        if (perfil == null) {
            throw new RecursoNoEncontradoException("No existe el usuario " + usuarioId);
        }
        long vence = reloj.instant().getEpochSecond() + vigenciaSegundos;
        String datos = usuarioId + "." + vence;
        return new CodigoQrDTO(datos + "." + firmar(datos), Instant.ofEpochSecond(vence), vigenciaSegundos);
    }

    /** Revisa la firma y la vigencia; si son buenas, trae los datos publicos de la persona. */
    public VerificacionQrDTO verificar(String codigo) {
        String[] partes = codigo == null ? new String[0] : codigo.trim().split("\\.");
        if (partes.length != 3) {
            return invalido();
        }
        long usuarioId;
        long vence;
        try {
            usuarioId = Long.parseLong(partes[0]);
            vence = Long.parseLong(partes[1]);
        } catch (NumberFormatException e) {
            return invalido();
        }
        byte[] esperada = Base64.getUrlDecoder().decode(firmar(partes[0] + "." + partes[1]));
        byte[] recibida;
        try {
            recibida = Base64.getUrlDecoder().decode(partes[2]);
        } catch (IllegalArgumentException e) {
            return invalido();
        }
        if (!MessageDigest.isEqual(esperada, recibida)) {
            return invalido();
        }
        Instant venceEn = Instant.ofEpochSecond(vence);
        if (!reloj.instant().isBefore(venceEn)) {
            return new VerificacionQrDTO(false, "VENCIDO",
                    "Este QR ya venció. Pide a la persona que abra su credencial otra vez.", null, venceEn);
        }
        UsuarioRemotoResponseDTO u;
        try {
            u = usuariosClient.buscarPorId(usuarioId);
        } catch (RecursoNoEncontradoException e) {
            u = null;
        }
        if (u == null) {
            return new VerificacionQrDTO(false, "NO_EXISTE", "La cuenta de este QR ya no existe.", null, venceEn);
        }
        PersonaQrDTO persona = new PersonaQrDTO(u.getId(), u.getNombre(), u.getApellidos(), u.getTipoUsuario(),
                u.getNumeroControl(), u.getRfc(), u.getEstado(), u.getFotografiaUrl());
        if ("INACTIVO".equals(u.getEstado())) {
            return new VerificacionQrDTO(false, "INACTIVO", "La cuenta de esta persona está inactiva.", persona, venceEn);
        }
        return new VerificacionQrDTO(true, "VALIDO", "Credencial válida de EventoITCH.", persona, venceEn);
    }

    private static VerificacionQrDTO invalido() {
        return new VerificacionQrDTO(false, "INVALIDO", "Este QR no es una credencial de EventoITCH.", null, null);
    }

    private String firmar(String datos) {
        byte[] completa = hmac(llave, datos);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOf(completa, BYTES_FIRMA));
    }

    private static byte[] hmac(byte[] llave, String datos) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(llave, "HmacSHA256"));
            return mac.doFinal(datos.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("No se pudo firmar el QR de la credencial", e);
        }
    }
}
