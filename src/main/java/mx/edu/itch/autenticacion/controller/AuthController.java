package mx.edu.itch.autenticacion.controller;

import java.util.List;
import java.util.Map;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import mx.edu.itch.autenticacion.dto.CredencialQrDTOs;
import mx.edu.itch.autenticacion.service.CredencialQrService;
import mx.edu.itch.autenticacion.config.DatosCliente;
import mx.edu.itch.autenticacion.config.UsuarioAutenticado;
import mx.edu.itch.autenticacion.dto.AccesoResponseDTO;
import mx.edu.itch.autenticacion.dto.AuthResponseDTO;
import mx.edu.itch.autenticacion.dto.CodigoDosPasosRequestDTO;
import mx.edu.itch.autenticacion.dto.CodigosRespaldoDTO;
import mx.edu.itch.autenticacion.dto.DesactivarDosPasosRequestDTO;
import mx.edu.itch.autenticacion.dto.DosPasosEstadoDTO;
import mx.edu.itch.autenticacion.dto.DosPasosInicioDTO;
import mx.edu.itch.autenticacion.dto.LlaveAccesoDTOs;
import mx.edu.itch.autenticacion.dto.LoginDosPasosRequestDTO;
import mx.edu.itch.autenticacion.dto.LoginRequestDTO;
import mx.edu.itch.autenticacion.dto.PasswordTemporalRequestDTO;
import mx.edu.itch.autenticacion.dto.PasswordRequestDTO;
import mx.edu.itch.autenticacion.dto.RegistroRequestDTO;
import mx.edu.itch.autenticacion.dto.RestablecerConEnlaceRequestDTO;
import mx.edu.itch.autenticacion.dto.RestablecerPasswordRequestDTO;
import mx.edu.itch.autenticacion.dto.ValidarResponseDTO;
import mx.edu.itch.autenticacion.service.AccesoService;
import mx.edu.itch.autenticacion.service.AuthService;
import mx.edu.itch.autenticacion.service.DosPasosService;
import mx.edu.itch.autenticacion.service.LlaveAccesoService;
import mx.edu.itch.autenticacion.service.EnlaceRestablecerService;

/**
 * Endpoints de /api/v1/auth (contrato, seccion 8).
 * Quien puede usar cada uno se define en SecurityConfig.
 */
@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;
    private final AccesoService accesoService;
    private final EnlaceRestablecerService enlaceRestablecerService;
    private final DosPasosService dosPasosService;
    private final LlaveAccesoService llaveAccesoService;
    private final CredencialQrService credencialQrService;

    /** Publico: solo ESTUDIANTE o INVITADO. */
    @PostMapping("/registro")
    public ResponseEntity<AuthResponseDTO> registro(@Valid @RequestBody RegistroRequestDTO dto,
            HttpServletRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(authService.registrarPublico(dto, DatosCliente.de(request)));
    }

    /** ADMINISTRADOR: cualquier rol. */
    @PostMapping("/admin/registro")
    public ResponseEntity<AuthResponseDTO> registroPorAdministrador(@Valid @RequestBody RegistroRequestDTO dto,
            @AuthenticationPrincipal UsuarioAutenticado solicitante) {
        return ResponseEntity.status(HttpStatus.CREATED).body(authService.registrarPorAdministrador(dto, solicitante));
    }

    /** Publico. */
    @PostMapping("/login")
    public ResponseEntity<Object> login(@Valid @RequestBody LoginRequestDTO dto, HttpServletRequest request) {
        // IP y navegador para la tabla accesos y las alertas de seguridad
        return responder(authService.login(dto, DatosCliente.de(request)));
    }

    /**
     * 200 con el token, o 202 si falta algo: cambiar la contrasena temporal (POST /password/temporal) o el codigo
     * de la verificacion en dos pasos (POST /login/dos-pasos con el desafio).
     */
    private static ResponseEntity<Object> responder(AuthService.ResultadoLogin resultado) {
        if (resultado.pendiente() != null) {
            return ResponseEntity.status(HttpStatus.ACCEPTED).body(resultado.pendiente());
        }
        if (resultado.dosPasos() != null) {
            return ResponseEntity.status(HttpStatus.ACCEPTED).body(resultado.dosPasos());
        }
        return ResponseEntity.ok(resultado.sesion());
    }

    // ---------- Llaves de acceso (passkeys / WebAuthn, contrato seccion 8) ----------

    /** Publico: opciones para que el navegador firme con una llave guardada (sin escribir usuario ni contrasena). */
    @PostMapping("/login/llave/opciones")
    public LlaveAccesoDTOs.OpcionesResponseDTO opcionesLoginLlave() {
        return llaveAccesoService.opcionesParaEntrar();
    }

    /** Publico: entrar con la llave. Cuenta como verificacion en dos pasos (dosPasos=true). */
    @PostMapping("/login/llave")
    public AuthResponseDTO loginLlave(@Valid @RequestBody LlaveAccesoDTOs.LoginLlaveRequestDTO dto,
            HttpServletRequest request) {
        return llaveAccesoService.entrar(dto, DatosCliente.de(request));
    }

    /** Mis llaves de acceso (Mi perfil > Seguridad). */
    @GetMapping("/llaves")
    public List<LlaveAccesoDTOs.LlaveAccesoResponseDTO> misLlaves(
            @AuthenticationPrincipal UsuarioAutenticado solicitante) {
        return llaveAccesoService.listar(solicitante);
    }

    /** Con la contrasena correcta, opciones para que el navegador cree una llave nueva. */
    @PostMapping("/llaves/opciones")
    public LlaveAccesoDTOs.OpcionesResponseDTO opcionesNuevaLlave(
            @AuthenticationPrincipal UsuarioAutenticado solicitante,
            @Valid @RequestBody LlaveAccesoDTOs.CrearOpcionesRequestDTO dto) {
        return llaveAccesoService.opcionesParaCrear(solicitante, dto.password());
    }

    /** Guarda la llave que creo el navegador. 201. */
    @PostMapping("/llaves")
    public ResponseEntity<LlaveAccesoDTOs.LlaveAccesoResponseDTO> crearLlave(
            @AuthenticationPrincipal UsuarioAutenticado solicitante,
            @Valid @RequestBody LlaveAccesoDTOs.CrearLlaveRequestDTO dto, HttpServletRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(llaveAccesoService.crear(solicitante, dto, DatosCliente.de(request)));
    }

    /** Borra una de mis llaves. 204; 404 si no es mia. */
    @DeleteMapping("/llaves/{id}")
    public ResponseEntity<Void> borrarLlave(@PathVariable Long id,
            @AuthenticationPrincipal UsuarioAutenticado solicitante, HttpServletRequest request) {
        llaveAccesoService.borrar(solicitante, id, DatosCliente.de(request));
        return ResponseEntity.noContent().build();
    }

    /** Publico: segundo paso del login con el desafio y el codigo de la app (o uno de respaldo). */
    @PostMapping("/login/dos-pasos")
    public AuthResponseDTO loginDosPasos(@Valid @RequestBody LoginDosPasosRequestDTO dto, HttpServletRequest request) {
        return authService.loginDosPasos(dto, DatosCliente.de(request));
    }

    /**
     * Publico: cambiar la contrasena temporal (la puso un ADMINISTRADOR) por una propia. Responde el token, o 202
     * con el desafio si la cuenta tiene verificacion en dos pasos.
     */
    @PostMapping("/password/temporal")
    public ResponseEntity<Object> cambiarPasswordTemporal(@Valid @RequestBody PasswordTemporalRequestDTO dto,
            HttpServletRequest request) {
        return responder(authService.cambiarPasswordTemporal(dto, DatosCliente.de(request)));
    }

    // ---------- Verificacion en dos pasos (contrato, seccion 8) ----------

    @GetMapping("/dos-pasos")
    public DosPasosEstadoDTO estadoDosPasos(@AuthenticationPrincipal UsuarioAutenticado solicitante) {
        return dosPasosService.estado(solicitante);
    }

    /** Secreto nuevo y la direccion otpauth:// para el QR (todavia no queda activo). */
    @PostMapping("/dos-pasos/iniciar")
    public DosPasosInicioDTO iniciarDosPasos(@AuthenticationPrincipal UsuarioAutenticado solicitante) {
        return dosPasosService.iniciar(solicitante);
    }

    /** Con el primer codigo de la app se enciende; regresa los 10 codigos de respaldo (solo esta vez). */
    @PostMapping("/dos-pasos/activar")
    public CodigosRespaldoDTO activarDosPasos(@AuthenticationPrincipal UsuarioAutenticado solicitante,
            @Valid @RequestBody CodigoDosPasosRequestDTO dto, HttpServletRequest request) {
        return dosPasosService.activar(solicitante, dto.getCodigo(), DatosCliente.de(request));
    }

    /** Otros 10 codigos de respaldo (los anteriores dejan de servir). */
    @PostMapping("/dos-pasos/codigos")
    public CodigosRespaldoDTO nuevosCodigos(@AuthenticationPrincipal UsuarioAutenticado solicitante,
            @Valid @RequestBody CodigoDosPasosRequestDTO dto, HttpServletRequest request) {
        return dosPasosService.regenerarCodigos(solicitante, dto.getCodigo(), DatosCliente.de(request));
    }

    /** Apagarlo (con contrasena y codigo). No se puede si su rol lo tiene obligatorio. */
    @DeleteMapping("/dos-pasos")
    public ResponseEntity<Void> desactivarDosPasos(@AuthenticationPrincipal UsuarioAutenticado solicitante,
            @Valid @RequestBody DesactivarDosPasosRequestDTO dto, HttpServletRequest request) {
        dosPasosService.desactivar(solicitante, dto.getPassword(), dto.getCodigo(), DatosCliente.de(request));
        return ResponseEntity.noContent().build();
    }

    /** ADMINISTRADOR: quitarselo a alguien que perdio el celular y los codigos (cierra su sesion). */
    @DeleteMapping("/admin/usuarios/{usuarioId}/dos-pasos")
    public ResponseEntity<Void> quitarDosPasos(@PathVariable Long usuarioId,
            @AuthenticationPrincipal UsuarioAutenticado solicitante, HttpServletRequest request) {
        dosPasosService.quitarPorAdministrador(usuarioId, solicitante, DatosCliente.de(request));
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@AuthenticationPrincipal UsuarioAutenticado solicitante) {
        authService.logout(solicitante);
        return ResponseEntity.noContent().build();
    }

    /** QR de identidad de mi credencial: codigo firmado que vence en 2 minutos. */
    @GetMapping("/credencial/qr")
    public CredencialQrDTOs.CodigoQrDTO miCredencialQr(@AuthenticationPrincipal UsuarioAutenticado solicitante) {
        return credencialQrService.emitir(solicitante.usuarioId());
    }

    /** ADMINISTRADOR: el QR de identidad de cualquier cuenta. */
    @GetMapping("/admin/usuarios/{usuarioId}/credencial/qr")
    public CredencialQrDTOs.CodigoQrDTO credencialQrDe(@PathVariable Long usuarioId) {
        return credencialQrService.emitir(usuarioId);
    }

    /** Publico: quien escanea el QR ve si la credencial es valida y de quien es. */
    @PostMapping("/credencial/verificar")
    public CredencialQrDTOs.VerificacionQrDTO verificarCredencial(@RequestBody CredencialQrDTOs.VerificarQrRequestDTO cuerpo) {
        return credencialQrService.verificar(cuerpo == null ? null : cuerpo.codigo());
    }

    /** Lo usan el frontend y otros servicios para saber si el token sigue vigente. */
    @GetMapping("/validar")
    public ValidarResponseDTO validar(@AuthenticationPrincipal UsuarioAutenticado solicitante) {
        return authService.validar(solicitante);
    }

    @PutMapping("/password")
    public ResponseEntity<Void> cambiarPassword(@AuthenticationPrincipal UsuarioAutenticado solicitante,
            @Valid @RequestBody PasswordRequestDTO dto, HttpServletRequest request) {
        authService.cambiarPassword(solicitante, dto, DatosCliente.de(request));
        return ResponseEntity.noContent().build();
    }

    /** ADMINISTRADOR: restablece la contrasena de otra cuenta (cierra su sesion y le quita el bloqueo). */
    @PutMapping("/admin/usuarios/{usuarioId}/password")
    public ResponseEntity<Void> restablecerPassword(@PathVariable Long usuarioId,
            @Valid @RequestBody RestablecerPasswordRequestDTO dto,
            @AuthenticationPrincipal UsuarioAutenticado solicitante, HttpServletRequest request) {
        authService.restablecerPassword(usuarioId, dto, solicitante, DatosCliente.de(request));
        return ResponseEntity.noContent().build();
    }

    /**
     * ADMINISTRADOR: en lugar de escribir una contrasena, le manda a esa cuenta un enlace por correo para que ponga
     * la suya. 202 si el correo salio; 503 si ms-notificaciones no respondio (usar PUT .../password).
     */
    @PostMapping("/admin/usuarios/{usuarioId}/password/enlace")
    public ResponseEntity<Map<String, String>> enviarEnlace(@PathVariable Long usuarioId,
            @AuthenticationPrincipal UsuarioAutenticado solicitante) {
        enlaceRestablecerService.enviar(usuarioId, solicitante);
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(Map.of("message",
                "Le enviamos un enlace por correo para que ponga su contrasena (vence en "
                        + enlaceRestablecerService.getMinutos() + " minutos)"));
    }

    /** Publico: con el token del enlace del correo, pone la contrasena nueva. 204, o 400 si el enlace no sirve. */
    @PostMapping("/password/restablecer")
    public ResponseEntity<Void> restablecerConEnlace(@Valid @RequestBody RestablecerConEnlaceRequestDTO dto,
            HttpServletRequest request) {
        enlaceRestablecerService.restablecer(dto, DatosCliente.de(request));
        return ResponseEntity.noContent().build();
    }

    /** Autenticado: sus propios accesos (login buenos y malos), mas recientes primero. Maximo 50. */
    @GetMapping("/accesos")
    public List<AccesoResponseDTO> accesos(@AuthenticationPrincipal UsuarioAutenticado solicitante,
            @RequestParam(defaultValue = "20") int limite) {
        return accesoService.ultimos(solicitante.usuarioId(), limite);
    }
}
