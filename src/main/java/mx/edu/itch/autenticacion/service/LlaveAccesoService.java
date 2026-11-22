package mx.edu.itch.autenticacion.service;

import java.io.IOException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.AssertionResult;
import com.yubico.webauthn.FinishAssertionOptions;
import com.yubico.webauthn.FinishRegistrationOptions;
import com.yubico.webauthn.RegistrationResult;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartAssertionOptions;
import com.yubico.webauthn.StartRegistrationOptions;
import com.yubico.webauthn.data.AuthenticatorSelectionCriteria;
import com.yubico.webauthn.data.PublicKeyCredential;
import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;
import com.yubico.webauthn.data.ResidentKeyRequirement;
import com.yubico.webauthn.data.UserIdentity;
import com.yubico.webauthn.data.UserVerificationRequirement;
import com.yubico.webauthn.exception.AssertionFailedException;
import com.yubico.webauthn.exception.RegistrationFailedException;

import lombok.extern.slf4j.Slf4j;
import mx.edu.itch.autenticacion.config.DatosCliente;
import mx.edu.itch.autenticacion.config.LimitadorPorIp;
import mx.edu.itch.autenticacion.config.UsuarioAutenticado;
import mx.edu.itch.autenticacion.dto.AuthResponseDTO;
import mx.edu.itch.autenticacion.dto.LlaveAccesoDTOs.CrearLlaveRequestDTO;
import mx.edu.itch.autenticacion.dto.LlaveAccesoDTOs.LlaveAccesoResponseDTO;
import mx.edu.itch.autenticacion.dto.LlaveAccesoDTOs.LoginLlaveRequestDTO;
import mx.edu.itch.autenticacion.dto.LlaveAccesoDTOs.OpcionesResponseDTO;
import mx.edu.itch.autenticacion.entity.Credencial;
import mx.edu.itch.autenticacion.entity.LlaveAcceso;
import mx.edu.itch.autenticacion.exception.ConflictoException;
import mx.edu.itch.autenticacion.exception.CuentaBloqueadaException;
import mx.edu.itch.autenticacion.exception.NoAutenticadoException;
import mx.edu.itch.autenticacion.exception.RecursoNoEncontradoException;
import mx.edu.itch.autenticacion.exception.SinPermisoException;
import mx.edu.itch.autenticacion.exception.ValidacionException;
import mx.edu.itch.autenticacion.repository.CredencialRepository;
import mx.edu.itch.autenticacion.repository.LlaveAccesoRepository;

/**
 * Llaves de acceso (passkeys / WebAuthn), contrato seccion 8. La libreria de Yubico revisa las firmas; aqui se
 * guardan las llaves publicas y se lleva el control de cada "ceremonia" (pedir opciones -> el navegador pide la
 * huella -> se manda la respuesta). Cada ceremonia vive en memoria 5 minutos y sirve una sola vez.
 *
 * - Crear una llave pide la contrasena otra vez. Si la cuenta ya tiene un segundo paso (app o una llave), ademas
 *   la sesion debe haber entrado con el (dosPasos), para que quien solo sepa la contrasena no agregue su llave.
 * - Entrar con una llave no pide contrasena y cuenta como verificacion en dos pasos (token con dosPasos=true).
 */
@Slf4j
@Service
public class LlaveAccesoService {

    static final int MAXIMO_LLAVES = 10;
    static final long VIGENCIA_SEGUNDOS = 300;
    private static final String NO_VALIDA = "La llave de acceso no es valida o no esta registrada en esta cuenta";
    private static final String SOLICITUD_VENCIDA = "La solicitud vencio, intentalo de nuevo";

    private final RelyingParty relyingParty;
    private final LlaveAccesoRepository llaveRepository;
    private final CredencialRepository credencialRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthService authService;
    private final AlertaSeguridadService alertas;
    private final LimitadorPorIp limitador;
    private final Clock reloj;
    private final ObjectMapper json = new ObjectMapper();
    private final SecureRandom azar = new SecureRandom();

    /** Ceremonias abiertas: solicitud -> opciones que se mandaron (JSON de Yubico), de quien y hasta cuando. */
    private final Map<String, Ceremonia> ceremonias = new ConcurrentHashMap<>();

    private record Ceremonia(String opciones, Long usuarioId, Instant expira) {
    }

    @Autowired
    public LlaveAccesoService(RelyingParty relyingParty, LlaveAccesoRepository llaveRepository,
            CredencialRepository credencialRepository, PasswordEncoder passwordEncoder, AuthService authService,
            AlertaSeguridadService alertas, LimitadorPorIp limitador) {
        this(relyingParty, llaveRepository, credencialRepository, passwordEncoder, authService, alertas, limitador,
                Clock.system(ZoneId.of("America/Mexico_City")));
    }

    LlaveAccesoService(RelyingParty relyingParty, LlaveAccesoRepository llaveRepository,
            CredencialRepository credencialRepository, PasswordEncoder passwordEncoder, AuthService authService,
            AlertaSeguridadService alertas, LimitadorPorIp limitador, Clock reloj) {
        this.relyingParty = relyingParty;
        this.llaveRepository = llaveRepository;
        this.credencialRepository = credencialRepository;
        this.passwordEncoder = passwordEncoder;
        this.authService = authService;
        this.alertas = alertas;
        this.limitador = limitador;
        this.reloj = reloj;
    }

    // ---------- Mi perfil: crear, ver y borrar ----------

    /** GET /auth/llaves: las llaves de la cuenta, la mas nueva primero. */
    public List<LlaveAccesoResponseDTO> listar(UsuarioAutenticado solicitante) {
        return llaveRepository.findByUsuarioIdOrderByFechaCreacionDesc(solicitante.usuarioId()).stream()
                .map(l -> new LlaveAccesoResponseDTO(l.getId(), l.getNombre(), l.getFechaCreacion(), l.getUltimoUso()))
                .toList();
    }

    /** POST /auth/llaves/opciones: con la contrasena correcta da las opciones para que el navegador cree la llave. */
    public OpcionesResponseDTO opcionesParaCrear(UsuarioAutenticado solicitante, String password) {
        Credencial credencial = obtener(solicitante);
        long espera = limitador.intentar("llave-password|" + credencial.getUsuarioId(), 5, 900);
        if (espera > 0) {
            throw new CuentaBloqueadaException("Demasiados intentos con la contrasena; espera "
                    + Math.max(1, espera / 60) + " min para crear una llave");
        }
        if (!passwordEncoder.matches(password, credencial.getPasswordHash())) {
            throw new ValidacionException("La contrasena no coincide");
        }
        long llaves = llaveRepository.countByUsuarioId(credencial.getUsuarioId());
        if ((credencial.isDosPasosActivo() || llaves > 0) && !solicitante.dosPasos()) {
            throw new SinPermisoException("Para agregar una llave, entra con tu codigo de verificacion en dos pasos "
                    + "o con una de tus llaves de acceso");
        }
        if (llaves >= MAXIMO_LLAVES) {
            throw new ConflictoException("Ya tienes " + MAXIMO_LLAVES + " llaves; borra una que ya no uses");
        }

        PublicKeyCredentialCreationOptions opciones = relyingParty.startRegistration(StartRegistrationOptions.builder()
                .user(UserIdentity.builder()
                        .name(credencial.getUsername())
                        .displayName(credencial.getUsername())
                        .id(RepositorioLlavesWebAuthn.userHandle(credencial.getUsuarioId()))
                        .build())
                .authenticatorSelection(AuthenticatorSelectionCriteria.builder()
                        // La llave se guarda en el dispositivo (sirve para entrar sin escribir el usuario)
                        .residentKey(ResidentKeyRequirement.REQUIRED)
                        // Siempre con huella, rostro o PIN del dispositivo
                        .userVerification(UserVerificationRequirement.REQUIRED)
                        .build())
                .timeout(VIGENCIA_SEGUNDOS * 1000)
                .build());
        try {
            return guardarCeremonia(opciones.toJson(), credencial.getUsuarioId(), opciones.toCredentialsCreateJson());
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("No se pudieron preparar las opciones de la llave", e);
        }
    }

    /** POST /auth/llaves: revisa lo que respondio el navegador y guarda la llave publica. 201. */
    @Transactional
    public LlaveAccesoResponseDTO crear(UsuarioAutenticado solicitante, CrearLlaveRequestDTO dto, DatosCliente cliente) {
        Credencial credencial = obtener(solicitante);
        Ceremonia ceremonia = tomarCeremonia(dto.solicitud());
        if (!credencial.getUsuarioId().equals(ceremonia.usuarioId())) {
            throw new ValidacionException(SOLICITUD_VENCIDA);
        }
        RegistrationResult resultado;
        try {
            resultado = relyingParty.finishRegistration(FinishRegistrationOptions.builder()
                    .request(PublicKeyCredentialCreationOptions.fromJson(ceremonia.opciones()))
                    .response(PublicKeyCredential.parseRegistrationResponseJson(aTexto(dto.credencial())))
                    .build());
        } catch (RegistrationFailedException | IOException | RuntimeException e) {
            log.warn("No se pudo crear la llave de acceso de {}: {}", credencial.getUsername(), e.getMessage());
            throw new ValidacionException("El navegador no pudo crear la llave; intentalo de nuevo");
        }

        String credencialId = resultado.getKeyId().getId().getBase64Url();
        if (llaveRepository.findByCredencialId(credencialId).isPresent()) {
            throw new ConflictoException("Esa llave ya esta registrada");
        }
        LlaveAcceso llave = new LlaveAcceso();
        llave.setUsuarioId(credencial.getUsuarioId());
        llave.setCredencialId(credencialId);
        llave.setLlavePublica(resultado.getPublicKeyCose().getBase64Url());
        llave.setContador(resultado.getSignatureCount());
        llave.setNombre(nombre(dto.nombre(), cliente));
        llave = llaveRepository.save(llave);
        log.info("{} creo la llave de acceso '{}'", credencial.getUsername(), llave.getNombre());
        alertas.dosPasos(credencial, "se agregó la llave de acceso \"" + llave.getNombre() + "\"", cliente);
        return new LlaveAccesoResponseDTO(llave.getId(), llave.getNombre(), llave.getFechaCreacion(), null);
    }

    /** DELETE /auth/llaves/{id}: solo las propias (404 si es de otra cuenta). */
    @Transactional
    public void borrar(UsuarioAutenticado solicitante, Long id, DatosCliente cliente) {
        LlaveAcceso llave = llaveRepository.findById(id)
                .filter(l -> l.getUsuarioId().equals(solicitante.usuarioId()))
                .orElseThrow(() -> new RecursoNoEncontradoException("No tienes una llave de acceso con id " + id));
        llaveRepository.delete(llave);
        Credencial credencial = obtener(solicitante);
        log.info("{} borro la llave de acceso '{}'", credencial.getUsername(), llave.getNombre());
        alertas.dosPasos(credencial, "se borró la llave de acceso \"" + llave.getNombre() + "\"", cliente);
    }

    // ---------- Login (publico) ----------

    /** POST /auth/login/llave/opciones: opciones para que el navegador firme con cualquier llave guardada. */
    public OpcionesResponseDTO opcionesParaEntrar() {
        AssertionRequest solicitud = relyingParty.startAssertion(StartAssertionOptions.builder()
                .userVerification(UserVerificationRequirement.REQUIRED)
                .timeout(VIGENCIA_SEGUNDOS * 1000)
                .build());
        try {
            return guardarCeremonia(solicitud.toJson(), null, solicitud.toCredentialsGetJson());
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("No se pudieron preparar las opciones de la llave", e);
        }
    }

    /** POST /auth/login/llave: revisa la firma y abre la sesion como un login con 2FA (dosPasos=true). */
    @Transactional
    public AuthResponseDTO entrar(LoginLlaveRequestDTO dto, DatosCliente cliente) {
        Ceremonia ceremonia = tomarCeremonia(dto.solicitud());
        AssertionResult resultado;
        try {
            resultado = relyingParty.finishAssertion(FinishAssertionOptions.builder()
                    .request(AssertionRequest.fromJson(ceremonia.opciones()))
                    .response(PublicKeyCredential.parseAssertionResponseJson(aTexto(dto.credencial())))
                    .build());
        } catch (AssertionFailedException | IOException | RuntimeException e) {
            log.warn("Login con llave de acceso rechazado: {}", e.getMessage());
            throw new NoAutenticadoException(NO_VALIDA);
        }
        if (!resultado.isSuccess()) {
            throw new NoAutenticadoException(NO_VALIDA);
        }

        LlaveAcceso llave = llaveRepository.findByCredencialId(resultado.getCredential().getCredentialId().getBase64Url())
                .orElseThrow(() -> new NoAutenticadoException(NO_VALIDA));
        llave.setContador(resultado.getSignatureCount());
        llave.setUltimoUso(LocalDateTime.now(reloj));
        llaveRepository.save(llave);

        Credencial credencial = credencialRepository.findByUsuarioId(llave.getUsuarioId())
                .orElseThrow(() -> new NoAutenticadoException(NO_VALIDA));
        return authService.entrarConLlave(credencial, cliente);
    }

    // ---------- Ceremonias en memoria ----------

    private OpcionesResponseDTO guardarCeremonia(String opciones, Long usuarioId, String paraElNavegador)
            throws JsonProcessingException {
        limpiarVencidas();
        byte[] bytes = new byte[24];
        azar.nextBytes(bytes);
        String solicitud = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        ceremonias.put(solicitud, new Ceremonia(opciones, usuarioId, reloj.instant().plusSeconds(VIGENCIA_SEGUNDOS)));
        // Yubico da {"publicKey": {...}}; al front solo le hace falta lo de adentro
        Map<String, Object> envoltura = json.readValue(paraElNavegador, new TypeReference<Map<String, Object>>() {
        });
        @SuppressWarnings("unchecked")
        Map<String, Object> publicKey = (Map<String, Object>) envoltura.get("publicKey");
        return new OpcionesResponseDTO(solicitud, publicKey);
    }

    /** Saca la ceremonia (sirve una sola vez); 400 si no existe o ya vencio. */
    private Ceremonia tomarCeremonia(String solicitud) {
        Ceremonia ceremonia = ceremonias.remove(solicitud);
        if (ceremonia == null || ceremonia.expira().isBefore(reloj.instant())) {
            throw new ValidacionException(SOLICITUD_VENCIDA);
        }
        return ceremonia;
    }

    private void limpiarVencidas() {
        Instant ahora = reloj.instant();
        ceremonias.values().removeIf(c -> c.expira().isBefore(ahora));
    }

    int ceremoniasAbiertas() {
        return ceremonias.size();
    }

    private String aTexto(Map<String, Object> credencial) throws JsonProcessingException {
        return json.writeValueAsString(credencial);
    }

    private static String nombre(String pedido, DatosCliente cliente) {
        if (pedido != null && !pedido.isBlank()) {
            return pedido.trim();
        }
        return AlertaSeguridadService.describir(cliente == null ? null : cliente.navegador());
    }

    private Credencial obtener(UsuarioAutenticado solicitante) {
        return credencialRepository.findByUsuarioId(solicitante.usuarioId())
                .orElseThrow(() -> new NoAutenticadoException("La cuenta de este token ya no existe"));
    }
}
