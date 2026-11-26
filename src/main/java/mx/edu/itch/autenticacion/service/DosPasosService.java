package mx.edu.itch.autenticacion.service;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import mx.edu.itch.autenticacion.config.DatosCliente;
import mx.edu.itch.autenticacion.config.DosPasosObligatorio;
import mx.edu.itch.autenticacion.config.UsuarioAutenticado;
import mx.edu.itch.autenticacion.dto.CodigosRespaldoDTO;
import mx.edu.itch.autenticacion.dto.DosPasosEstadoDTO;
import mx.edu.itch.autenticacion.dto.DosPasosInicioDTO;
import mx.edu.itch.autenticacion.entity.CodigoRespaldo;
import mx.edu.itch.autenticacion.entity.Credencial;
import mx.edu.itch.autenticacion.entity.Rol;
import mx.edu.itch.autenticacion.exception.ConflictoException;
import mx.edu.itch.autenticacion.exception.NoAutenticadoException;
import mx.edu.itch.autenticacion.exception.RecursoNoEncontradoException;
import mx.edu.itch.autenticacion.exception.SinPermisoException;
import mx.edu.itch.autenticacion.exception.ValidacionException;
import mx.edu.itch.autenticacion.repository.CodigoRespaldoRepository;
import mx.edu.itch.autenticacion.repository.CredencialRepository;

/**
 * Verificacion en dos pasos con app de autenticacion (contrato, seccion 8). Aqui vive todo lo del 2FA menos el
 * login en dos pasos, que esta en AuthService porque usa su bloqueo por intentos fallidos.
 *
 * Activar: iniciar (secreto nuevo, cifrado) -> la persona escanea el QR -> activar con el primer codigo
 * (se encienden y se dan 10 codigos de respaldo, que solo se muestran esa vez).
 */
@Service
public class DosPasosService {

    static final int CODIGOS = 10;
    static final int LARGO_CODIGO = 10;
    static final int MINUTOS_DESAFIO = 5;
    static final int INTENTOS_DESAFIO = 5;
    /** Sin letras que se confunden (0/O, 1/I/L) para dictarlos o copiarlos a mano. */
    private static final String ALFABETO = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";

    private static final Logger log = LoggerFactory.getLogger(DosPasosService.class);

    /** Como salio la revision de un codigo en el login. */
    public enum ResultadoCodigo { APP, RESPALDO, INCORRECTO }

    private final CredencialRepository credencialRepository;
    private final CodigoRespaldoRepository codigoRespaldoRepository;
    private final CifradoSecreto cifrado;
    private final DosPasosObligatorio obligatorio;
    private final PasswordEncoder passwordEncoder;
    private final AlertaSeguridadService alertas;
    private final String emisor;
    private final boolean reiniciarAdmin;
    private final Clock reloj;
    private final SecureRandom azar = new SecureRandom();

    @Autowired
    public DosPasosService(CredencialRepository credencialRepository, CodigoRespaldoRepository codigoRespaldoRepository,
            CifradoSecreto cifrado, DosPasosObligatorio obligatorio, PasswordEncoder passwordEncoder,
            AlertaSeguridadService alertas, @Value("${dos-pasos.emisor:EventoITCH}") String emisor,
            @Value("${dos-pasos.reiniciar-admin:false}") boolean reiniciarAdmin) {
        this(credencialRepository, codigoRespaldoRepository, cifrado, obligatorio, passwordEncoder, alertas, emisor,
                reiniciarAdmin, Clock.systemDefaultZone());
    }

    DosPasosService(CredencialRepository credencialRepository, CodigoRespaldoRepository codigoRespaldoRepository,
            CifradoSecreto cifrado, DosPasosObligatorio obligatorio, PasswordEncoder passwordEncoder,
            AlertaSeguridadService alertas, String emisor, boolean reiniciarAdmin, Clock reloj) {
        this.credencialRepository = credencialRepository;
        this.codigoRespaldoRepository = codigoRespaldoRepository;
        this.cifrado = cifrado;
        this.obligatorio = obligatorio;
        this.passwordEncoder = passwordEncoder;
        this.alertas = alertas;
        this.emisor = emisor;
        this.reiniciarAdmin = reiniciarAdmin;
        this.reloj = reloj;
    }

    // ---------- Activar, estado, desactivar ----------

    /** GET /auth/dos-pasos */
    @Transactional(readOnly = true)
    public DosPasosEstadoDTO estado(UsuarioAutenticado solicitante) {
        Credencial credencial = obtener(solicitante.usuarioId());
        long restantes = credencial.isDosPasosActivo()
                ? codigoRespaldoRepository.countByUsuarioIdAndUsadoEnIsNull(credencial.getUsuarioId())
                : 0;
        return new DosPasosEstadoDTO(credencial.isDosPasosActivo(), obligatorio.aplica(credencial.getRol().name()),
                restantes, solicitante.dosPasos());
    }

    /** POST /auth/dos-pasos/iniciar: secreto nuevo (todavia apagado). Si ya estaba activo, 409. */
    @Transactional
    public DosPasosInicioDTO iniciar(UsuarioAutenticado solicitante) {
        Credencial credencial = obtener(solicitante.usuarioId());
        if (credencial.isDosPasosActivo()) {
            throw new ConflictoException("La verificacion en dos pasos ya esta activa en tu cuenta");
        }
        byte[] secreto = Totp.nuevoSecreto(azar);
        credencial.setDosPasosSecreto(cifrado.cifrar(secreto));
        credencial.setDosPasosUltimoPaso(null);
        credencialRepository.save(credencial);
        String base32 = Totp.base32(secreto);
        String etiqueta = codificar(emisor) + ":" + codificar(credencial.getUsername());
        String url = "otpauth://totp/" + etiqueta + "?secret=" + base32 + "&issuer=" + codificar(emisor)
                + "&algorithm=SHA1&digits=" + Totp.DIGITOS + "&period=" + Totp.SEGUNDOS_POR_PASO;
        return new DosPasosInicioDTO(base32, url);
    }

    /** POST /auth/dos-pasos/activar: con el primer codigo correcto se enciende y se dan los codigos de respaldo. */
    @Transactional
    public CodigosRespaldoDTO activar(UsuarioAutenticado solicitante, String codigo, DatosCliente cliente) {
        Credencial credencial = obtener(solicitante.usuarioId());
        if (credencial.isDosPasosActivo()) {
            throw new ConflictoException("La verificacion en dos pasos ya esta activa en tu cuenta");
        }
        if (credencial.getDosPasosSecreto() == null) {
            throw new ValidacionException("Primero escanea el codigo QR (iniciar)");
        }
        if (!revisarApp(credencial, codigo)) {
            throw new ValidacionException("El codigo no coincide; revisa que la hora de tu celular este bien y "
                    + "escribe el codigo que se ve ahora en la app");
        }
        credencial.setDosPasosActivo(true);
        credencialRepository.save(credencial);
        List<String> codigos = nuevosCodigos(credencial.getUsuarioId());
        log.info("{} activo la verificacion en dos pasos", credencial.getUsername());
        alertas.dosPasos(credencial, "se activó la verificación en dos pasos", cliente); // alerta 7
        return new CodigosRespaldoDTO(codigos);
    }

    /** POST /auth/dos-pasos/codigos: otros 10 codigos de respaldo (los anteriores dejan de servir). */
    @Transactional
    public CodigosRespaldoDTO regenerarCodigos(UsuarioAutenticado solicitante, String codigo, DatosCliente cliente) {
        Credencial credencial = obtenerActivo(solicitante.usuarioId());
        if (!revisarApp(credencial, codigo)) {
            throw new ValidacionException("El codigo de la app no coincide");
        }
        credencialRepository.save(credencial);
        List<String> codigos = nuevosCodigos(credencial.getUsuarioId());
        alertas.dosPasos(credencial, "se generaron códigos de respaldo nuevos (los anteriores ya no sirven)", cliente);
        return new CodigosRespaldoDTO(codigos);
    }

    /** DELETE /auth/dos-pasos: con su contrasena y un codigo. No si su rol lo tiene obligatorio. */
    @Transactional
    public void desactivar(UsuarioAutenticado solicitante, String password, String codigo, DatosCliente cliente) {
        Credencial credencial = obtenerActivo(solicitante.usuarioId());
        if (obligatorio.aplica(credencial.getRol().name())) {
            throw new SinPermisoException("Tu rol (" + credencial.getRol()
                    + ") debe tener la verificacion en dos pasos; no se puede desactivar");
        }
        if (!passwordEncoder.matches(password, credencial.getPasswordHash())) {
            throw new ValidacionException("La contrasena no coincide");
        }
        if (revisarCodigo(credencial, codigo) == ResultadoCodigo.INCORRECTO) {
            throw new ValidacionException("El codigo no coincide");
        }
        apagar(credencial);
        alertas.dosPasos(credencial, "se desactivó la verificación en dos pasos", cliente);
    }

    /**
     * DELETE /auth/admin/usuarios/{usuarioId}/dos-pasos: un ADMINISTRADOR se lo quita a alguien que perdio el
     * celular y los codigos. Cierra su sesion; si su rol lo tiene obligatorio, lo vuelve a activar al entrar.
     */
    @Transactional
    public void quitarPorAdministrador(Long usuarioId, UsuarioAutenticado admin, DatosCliente cliente) {
        Credencial credencial = credencialRepository.findByUsuarioId(usuarioId)
                .orElseThrow(() -> new RecursoNoEncontradoException("El usuario " + usuarioId
                        + " no tiene cuenta para iniciar sesion"));
        if (credencial.isSuperAdministrador() && !admin.esSuperAdministrador()) {
            throw new SinPermisoException("Solo el super administrador puede quitar la verificacion en dos pasos del super administrador");
        }
        if (!credencial.isDosPasosActivo()) {
            throw new ConflictoException("Esa cuenta no tiene la verificacion en dos pasos activa");
        }
        apagar(credencial);
        credencial.setTokenActivo(null);
        credencialRepository.save(credencial);
        log.info("El administrador {} quito la verificacion en dos pasos de {}", admin.usuarioId(),
                credencial.getUsername());
        alertas.dosPasos(credencial, "un administrador quitó la verificación en dos pasos", cliente);
    }

    /** DOS_PASOS_REINICIAR_ADMIN=true: emergencia si el ultimo administrador perdio su celular y sus codigos. */
    @EventListener(ApplicationReadyEvent.class)
    @Transactional
    public void reiniciarAdministradores() {
        if (!reiniciarAdmin) {
            return;
        }
        for (Credencial admin : credencialRepository.findByRolAndDosPasosActivoTrue(Rol.ADMINISTRADOR)) {
            apagar(admin);
            admin.setTokenActivo(null);
            credencialRepository.save(admin);
            log.warn("DOS_PASOS_REINICIAR_ADMIN: se quito la verificacion en dos pasos de {}; quita la variable "
                    + "en cuanto entre y la vuelva a activar", admin.getUsername());
            alertas.dosPasos(admin, "se quitó la verificación en dos pasos al arrancar el sistema (emergencia)", null);
        }
    }

    // ---------- Login en dos pasos (lo usa AuthService) ----------

    /** Desafio nuevo para el segundo paso: 32 bytes al azar; solo se guarda su huella. Vence en 5 min. */
    public String crearDesafio(Credencial credencial) {
        byte[] bytes = new byte[32];
        azar.nextBytes(bytes);
        String desafio = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        credencial.setDesafioHash(huella(desafio));
        credencial.setDesafioExpira(LocalDateTime.now(reloj).plusMinutes(MINUTOS_DESAFIO));
        credencial.setDesafioIntentos(0);
        credencialRepository.save(credencial);
        return desafio;
    }

    public Optional<Credencial> buscarPorDesafio(String desafio) {
        return credencialRepository.findByDesafioHash(huella(desafio));
    }

    public boolean desafioVencido(Credencial credencial) {
        return credencial.getDesafioExpira() == null || !credencial.getDesafioExpira().isAfter(LocalDateTime.now(reloj))
                || credencial.getDesafioIntentos() >= INTENTOS_DESAFIO;
    }

    public void limpiarDesafio(Credencial credencial) {
        credencial.setDesafioHash(null);
        credencial.setDesafioExpira(null);
        credencial.setDesafioIntentos(0);
    }

    /**
     * Codigo de la app (6 digitos) o uno de respaldo. Si es de la app guarda el paso para que no se reuse;
     * si es de respaldo lo marca usado. No guarda la credencial: lo hace quien llama.
     */
    public ResultadoCodigo revisarCodigo(Credencial credencial, String codigo) {
        String limpio = codigo == null ? "" : codigo.replaceAll("[\\s-]", "").toUpperCase();
        if (limpio.matches("\\d{" + Totp.DIGITOS + "}")) {
            return revisarApp(credencial, limpio) ? ResultadoCodigo.APP : ResultadoCodigo.INCORRECTO;
        }
        if (limpio.length() == LARGO_CODIGO) {
            for (CodigoRespaldo guardado : codigoRespaldoRepository.findByUsuarioIdAndUsadoEnIsNull(credencial.getUsuarioId())) {
                if (passwordEncoder.matches(limpio, guardado.getCodigoHash())) {
                    guardado.setUsadoEn(LocalDateTime.now(reloj));
                    codigoRespaldoRepository.save(guardado);
                    return ResultadoCodigo.RESPALDO;
                }
            }
        }
        return ResultadoCodigo.INCORRECTO;
    }

    /** true si el codigo de 6 digitos de la app es valido ahora y no se habia usado (guarda el paso aceptado). */
    private boolean revisarApp(Credencial credencial, String codigo) {
        if (credencial.getDosPasosSecreto() == null) {
            return false;
        }
        byte[] secreto = cifrado.descifrar(credencial.getDosPasosSecreto());
        long paso = Totp.verificar(secreto, codigo == null ? null : codigo.trim(), Totp.paso(reloj.millis() / 1000),
                credencial.getDosPasosUltimoPaso());
        if (paso < 0) {
            return false;
        }
        credencial.setDosPasosUltimoPaso(paso);
        return true;
    }

    private List<String> nuevosCodigos(Long usuarioId) {
        codigoRespaldoRepository.deleteByUsuarioId(usuarioId);
        List<String> codigos = new ArrayList<>();
        for (int i = 0; i < CODIGOS; i++) {
            StringBuilder c = new StringBuilder();
            for (int j = 0; j < LARGO_CODIGO; j++) {
                c.append(ALFABETO.charAt(azar.nextInt(ALFABETO.length())));
            }
            codigos.add(c.toString());
            codigoRespaldoRepository.save(new CodigoRespaldo(usuarioId, passwordEncoder.encode(c.toString())));
        }
        // Se muestran en dos bloques de 5 para que sean faciles de leer: ABCDE-FGHJK (al revisarlos se quita el guion)
        return codigos.stream().map(c -> c.substring(0, 5) + "-" + c.substring(5)).toList();
    }

    private void apagar(Credencial credencial) {
        credencial.setDosPasosActivo(false);
        credencial.setDosPasosSecreto(null);
        credencial.setDosPasosUltimoPaso(null);
        limpiarDesafio(credencial);
        credencialRepository.save(credencial);
        codigoRespaldoRepository.deleteByUsuarioId(credencial.getUsuarioId());
    }

    private Credencial obtener(Long usuarioId) {
        return credencialRepository.findByUsuarioId(usuarioId)
                .orElseThrow(() -> new NoAutenticadoException("La cuenta de este token ya no existe"));
    }

    private Credencial obtenerActivo(Long usuarioId) {
        Credencial credencial = obtener(usuarioId);
        if (!credencial.isDosPasosActivo()) {
            throw new ConflictoException("La verificacion en dos pasos no esta activa en tu cuenta");
        }
        return credencial;
    }

    static String huella(String texto) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(texto.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String codificar(String texto) {
        return URLEncoder.encode(texto, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
