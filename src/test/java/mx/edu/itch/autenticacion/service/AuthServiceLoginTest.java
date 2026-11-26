package mx.edu.itch.autenticacion.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.LocalDateTime;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;

import mx.edu.itch.autenticacion.client.UsuariosClient;
import mx.edu.itch.autenticacion.config.DatosCliente;
import mx.edu.itch.autenticacion.config.JwtService;
import mx.edu.itch.autenticacion.config.UsuarioAutenticado;
import mx.edu.itch.autenticacion.dto.RestablecerPasswordRequestDTO;
import mx.edu.itch.autenticacion.exception.RecursoNoEncontradoException;
import mx.edu.itch.autenticacion.dto.AuthResponseDTO;
import mx.edu.itch.autenticacion.dto.LoginRequestDTO;
import mx.edu.itch.autenticacion.dto.PasswordTemporalRequestDTO;
import mx.edu.itch.autenticacion.exception.ValidacionException;
import mx.edu.itch.autenticacion.dto.UsuarioRemotoResponseDTO;
import mx.edu.itch.autenticacion.entity.Credencial;
import mx.edu.itch.autenticacion.entity.ResultadoAcceso;
import mx.edu.itch.autenticacion.entity.Rol;
import mx.edu.itch.autenticacion.exception.SinPermisoException;
import mx.edu.itch.autenticacion.exception.CuentaBloqueadaException;
import mx.edu.itch.autenticacion.exception.NoAutenticadoException;
import mx.edu.itch.autenticacion.mapper.RegistroMapper;
import mx.edu.itch.autenticacion.repository.CredencialRepository;

/**
 * Login con historial de accesos y bloqueo por intentos fallidos (contrato, seccion 8).
 * Prueba unitaria: no usa base de datos ni otros microservicios (todo con Mockito).
 */
@ExtendWith(MockitoExtension.class)
class AuthServiceLoginTest {

    @Mock
    CredencialRepository credencialRepository;
    @Mock
    UsuariosClient usuariosClient;
    @Mock
    RegistroMapper registroMapper;
    @Mock
    PasswordEncoder passwordEncoder;
    @Mock
    JwtService jwtService;
    @Mock
    AccesoService accesoService;
    @Mock
    AlertaSeguridadService alertaSeguridadService;
    @Mock
    PoliticaPassword politicaPassword;
    @Mock
    GeneradorPassword generadorPassword;
    @Mock
    mx.edu.itch.autenticacion.client.NotificacionClient notificacionClient;
    @Mock
    DosPasosService dosPasosService;
    @Mock
    mx.edu.itch.autenticacion.config.DosPasosObligatorio dosPasosObligatorio;
    @Mock
    mx.edu.itch.autenticacion.repository.LlaveAccesoRepository llaveAccesoRepository;

    @InjectMocks
    AuthService authService;

    final DatosCliente cliente = new DatosCliente("192.168.1.50", "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0");
    Credencial credencial;

    @BeforeEach
    void preparar() {
        ReflectionTestUtils.setField(authService, "intentosMaximos", 5);
        ReflectionTestUtils.setField(authService, "bloqueoMinutos", 15L);
        ReflectionTestUtils.setField(authService, "frontUrl", "http://localhost:5173");
        credencial = new Credencial();
        credencial.setUsuarioId(15L);
        credencial.setUsername("20520123");
        credencial.setPasswordHash("hash");
        credencial.setRol(Rol.ESTUDIANTE);
    }

    private LoginRequestDTO login(String password) {
        LoginRequestDTO dto = new LoginRequestDTO();
        dto.setUsername("20520123");
        dto.setPassword(password);
        return dto;
    }

    @Test
    void usernameInexistenteResponde401YLoGuarda() {
        when(credencialRepository.findByUsernameIgnoreCase("20520123")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> authService.login(login("x"), cliente))
                .isInstanceOf(NoAutenticadoException.class)
                .hasMessage("Usuario o contrasena incorrectos");
        verify(accesoService).registrar(isNull(), eq("20520123"), eq(ResultadoAcceso.USUARIO_INEXISTENTE), eq(cliente));
    }

    @Test
    void cuartoIntentoFallidoSigueSiendo401() {
        credencial.setIntentosFallidos(3);
        when(credencialRepository.findByUsernameIgnoreCase("20520123")).thenReturn(Optional.of(credencial));
        when(passwordEncoder.matches("mala", "hash")).thenReturn(false);

        assertThatThrownBy(() -> authService.login(login("mala"), cliente)).isInstanceOf(NoAutenticadoException.class);
        assertThat(credencial.getIntentosFallidos()).isEqualTo(4);
        assertThat(credencial.getBloqueadaHasta()).isNull();
        verify(accesoService).registrar(15L, "20520123", ResultadoAcceso.PASSWORD_INCORRECTA, cliente);
        verify(alertaSeguridadService, never()).cuentaBloqueada(any(), anyInt(), any(), any());
    }

    @Test
    void quintoIntentoFallidoBloquea15MinutosYMandaAlerta() {
        credencial.setIntentosFallidos(4);
        when(credencialRepository.findByUsernameIgnoreCase("20520123")).thenReturn(Optional.of(credencial));
        when(passwordEncoder.matches("mala", "hash")).thenReturn(false);

        assertThatThrownBy(() -> authService.login(login("mala"), cliente))
                .isInstanceOf(CuentaBloqueadaException.class)
                .hasMessageStartingWith("Tu cuenta esta bloqueada por intentos fallidos, intenta de nuevo a las ");
        assertThat(credencial.getIntentosFallidos()).isZero();
        assertThat(credencial.getBloqueadaHasta())
                .isBetween(LocalDateTime.now().plusMinutes(14), LocalDateTime.now().plusMinutes(16));
        verify(alertaSeguridadService).cuentaBloqueada(eq(credencial), eq(5), eq(cliente), any());
    }

    @Test
    void cuentaBloqueadaResponde429AunqueLaContrasenaSeaCorrecta() {
        credencial.setBloqueadaHasta(LocalDateTime.now().plusMinutes(10));
        when(credencialRepository.findByUsernameIgnoreCase("20520123")).thenReturn(Optional.of(credencial));

        assertThatThrownBy(() -> authService.login(login("buena"), cliente))
                .isInstanceOf(CuentaBloqueadaException.class);
        verify(passwordEncoder, never()).matches(anyString(), anyString());
        verify(accesoService).registrar(15L, "20520123", ResultadoAcceso.CUENTA_BLOQUEADA, cliente);
    }

    @Test
    void adminRestableceContrasenaCierraSesionQuitaBloqueoYAvisa() {
        credencial.setTokenActivo("jti-viejo");
        credencial.setIntentosFallidos(3);
        credencial.setBloqueadaHasta(LocalDateTime.now().plusMinutes(10));
        when(credencialRepository.findByUsuarioId(15L)).thenReturn(Optional.of(credencial));
        when(passwordEncoder.encode("NuevaClave2026")).thenReturn("hash-nuevo");
        RestablecerPasswordRequestDTO dto = new RestablecerPasswordRequestDTO();
        dto.setPasswordNueva("NuevaClave2026");

        authService.restablecerPassword(15L, dto, new UsuarioAutenticado(5L, "ADMIN", "ADMINISTRADOR", null), cliente);

        assertThat(credencial.getPasswordHash()).isEqualTo("hash-nuevo");
        assertThat(credencial.getTokenActivo()).isNull(); // se cierra la sesion abierta
        assertThat(credencial.getIntentosFallidos()).isZero();
        assertThat(credencial.getBloqueadaHasta()).isNull();
        assertThat(credencial.isDebeCambiarPassword()).isTrue(); // queda como temporal
        verify(alertaSeguridadService).passwordRestablecida(credencial, cliente);
    }

    private void prepararPerfilActivo() {
        UsuarioRemotoResponseDTO perfil = new UsuarioRemotoResponseDTO();
        perfil.setEstado("ACTIVO");
        perfil.setTipoUsuario("ESTUDIANTE");
        when(credencialRepository.findByUsernameIgnoreCase("20520123")).thenReturn(Optional.of(credencial));
        when(usuariosClient.buscarPorId(15L)).thenReturn(perfil);
    }

    private PasswordTemporalRequestDTO cambio(String actual, String nueva) {
        PasswordTemporalRequestDTO dto = new PasswordTemporalRequestDTO();
        dto.setUsername("20520123");
        dto.setPasswordActual(actual);
        dto.setPasswordNueva(nueva);
        return dto;
    }

    @Test
    void conContrasenaTemporalNoHayTokenHastaCambiarla() {
        credencial.setDebeCambiarPassword(true);
        credencial.setIntentosFallidos(2);
        prepararPerfilActivo();
        when(passwordEncoder.matches("Temporal2026", "hash")).thenReturn(true);

        AuthService.ResultadoLogin r = authService.login(login("Temporal2026"), cliente);

        assertThat(r.sesion()).isNull();
        assertThat(r.pendiente().requiereCambioPassword()).isTrue();
        assertThat(credencial.getIntentosFallidos()).isZero();
        verify(jwtService, never()).generar(anyString(), any(), anyString(), anyString());
    }

    @Test
    void alCambiarLaTemporalDejaDeSerTemporalYEntra() {
        credencial.setDebeCambiarPassword(true);
        prepararPerfilActivo();
        when(passwordEncoder.matches("Temporal2026", "hash")).thenReturn(true);
        when(passwordEncoder.matches("MiPropia2026", "hash")).thenReturn(false);
        when(passwordEncoder.encode("MiPropia2026")).thenReturn("hash-propio");
        when(jwtService.nuevoJti()).thenReturn("jti-nuevo");
        when(jwtService.generar(eq("20520123"), eq(15L), eq("ESTUDIANTE"), eq("jti-nuevo"), eq(false), anyBoolean())).thenReturn("token");

        AuthResponseDTO respuesta = authService.cambiarPasswordTemporal(cambio("Temporal2026", "MiPropia2026"), cliente).sesion();

        assertThat(respuesta.getToken()).isEqualTo("token");
        assertThat(credencial.isDebeCambiarPassword()).isFalse();
        assertThat(credencial.getPasswordHash()).isEqualTo("hash-propio");
        verify(politicaPassword).validar("MiPropia2026", "20520123");
        verify(alertaSeguridadService).passwordCambiada(credencial, cliente);
    }

    @Test
    void laNuevaNoPuedeSerIgualALaTemporal() {
        credencial.setDebeCambiarPassword(true);
        prepararPerfilActivo();
        when(passwordEncoder.matches("Temporal2026", "hash")).thenReturn(true);

        assertThatThrownBy(() -> authService.cambiarPasswordTemporal(cambio("Temporal2026", "Temporal2026"), cliente))
                .isInstanceOf(ValidacionException.class)
                .hasMessage("La contrasena nueva debe ser distinta a la temporal");
        assertThat(credencial.isDebeCambiarPassword()).isTrue();
    }

    @Test
    void conLaTemporalEquivocadaCuentaComoIntentoFallido() {
        credencial.setDebeCambiarPassword(true);
        when(credencialRepository.findByUsernameIgnoreCase("20520123")).thenReturn(Optional.of(credencial));
        when(passwordEncoder.matches("mala", "hash")).thenReturn(false);

        assertThatThrownBy(() -> authService.cambiarPasswordTemporal(cambio("mala", "MiPropia2026"), cliente))
                .isInstanceOf(NoAutenticadoException.class);
        assertThat(credencial.getIntentosFallidos()).isEqualTo(1);
        verify(passwordEncoder, never()).encode(anyString());
    }

    /** Un ADMINISTRADOR crea una cuenta DOCENTE nueva (sin contrasena = la genera el sistema). */
    private mx.edu.itch.autenticacion.dto.RegistroRequestDTO prepararRegistroPorAdmin(String password) {
        mx.edu.itch.autenticacion.dto.RegistroRequestDTO dto = new mx.edu.itch.autenticacion.dto.RegistroRequestDTO();
        dto.setNombre("Luis");
        dto.setTipoUsuario(Rol.DOCENTE);
        dto.setPassword(password);
        UsuarioRemotoResponseDTO perfil = new UsuarioRemotoResponseDTO();
        perfil.setId(20L);
        when(registroMapper.calcularUsername(dto)).thenReturn("LULU800101AB1");
        when(credencialRepository.findByUsernameIgnoreCase("LULU800101AB1")).thenReturn(Optional.empty());
        when(registroMapper.toUsuarioRemoto(dto)).thenReturn(new mx.edu.itch.autenticacion.dto.UsuarioRemotoRequestDTO());
        when(usuariosClient.crear(any())).thenReturn(perfil);
        when(credencialRepository.findByUsuarioId(20L)).thenReturn(Optional.empty());
        when(credencialRepository.saveAndFlush(any())).thenAnswer(inv -> inv.getArgument(0));
        when(passwordEncoder.encode(anyString())).thenReturn("hash-temporal");
        return dto;
    }

    @Test
    void unAdministradorNormalNoPuedeCrearOtroAdministrador() {
        var dto = new mx.edu.itch.autenticacion.dto.RegistroRequestDTO();
        dto.setTipoUsuario(Rol.ADMINISTRADOR);
        dto.setPassword("MiClave2026");
        // Admin normal (superAdmin=false): no puede crear administradores
        assertThatThrownBy(() -> authService.registrarPorAdministrador(dto,
                new UsuarioAutenticado(5L, "ADMIN", "ADMINISTRADOR", null)))
                .isInstanceOf(SinPermisoException.class)
                .hasMessageContaining("super administrador");
        verify(usuariosClient, never()).crear(any());
    }

    @Test
    void elSuperAdministradorSiPuedeCrearAdministrador() {
        var dto = prepararRegistroPorAdmin("MiClave2026");
        dto.setTipoUsuario(Rol.ADMINISTRADOR);
        // Super administrador (6o argumento = true): si puede
        AuthResponseDTO r = authService.registrarPorAdministrador(dto,
                new UsuarioAutenticado(5L, "ADMIN", "ADMINISTRADOR", null, false, true));
        assertThat(r.getUsuarioId()).isEqualTo(20L);
        verify(usuariosClient).crear(any());
    }

    @Test
    void cuentaCreadaPorAdminRecibeUsuarioYTemporalPorCorreoYNoAbreSesion() {
        var dto = prepararRegistroPorAdmin(null);
        when(generadorPassword.generar()).thenReturn("Kx7mQ2pR9taB");
        when(notificacionClient.enviarYEsperar(eq(20L), anyString(), anyString())).thenReturn(true);

        AuthResponseDTO r = authService.registrarPorAdministrador(dto, new UsuarioAutenticado(5L, "ADMIN", "ADMINISTRADOR", null));

        org.mockito.ArgumentCaptor<String> mensaje = org.mockito.ArgumentCaptor.forClass(String.class);
        verify(notificacionClient).enviarYEsperar(eq(20L), anyString(), mensaje.capture());
        assertThat(mensaje.getValue()).contains("Usuario: <b>LULU800101AB1</b>", "Contrase&ntilde;a temporal: <b>Kx7mQ2pR9taB</b>",
                "<a href=\"http://localhost:5173/login\">");
        assertThat(r.getCredencialesEnviadas()).isTrue();
        assertThat(r.getPasswordTemporal()).isNull(); // ya le llego por correo, no se le muestra al admin
        assertThat(r.getToken()).isNull(); // no se abre sesion para la cuenta nueva
        org.mockito.ArgumentCaptor<Credencial> guardada = org.mockito.ArgumentCaptor.forClass(Credencial.class);
        verify(credencialRepository).saveAndFlush(guardada.capture());
        assertThat(guardada.getValue().isDebeCambiarPassword()).isTrue();
        assertThat(guardada.getValue().getTokenActivo()).isNull();
    }

    @Test
    void elNombreSeEscapaParaQueNoMetanHtmlEnElCorreo() {
        var dto = prepararRegistroPorAdmin(null);
        dto.setNombre("<a href='http://malo.test'>Luis</a>");
        when(generadorPassword.generar()).thenReturn("Kx7mQ2pR9taB");
        when(notificacionClient.enviarYEsperar(eq(20L), anyString(), anyString())).thenReturn(true);

        authService.registrarPorAdministrador(dto, new UsuarioAutenticado(5L, "ADMIN", "ADMINISTRADOR", null));

        org.mockito.ArgumentCaptor<String> mensaje = org.mockito.ArgumentCaptor.forClass(String.class);
        verify(notificacionClient).enviarYEsperar(eq(20L), anyString(), mensaje.capture());
        assertThat(mensaje.getValue()).doesNotContain("malo.test'>").contains("&lt;a href=&#39;http://malo.test&#39;&gt;");
    }

    @Test
    void siElCorreoNoSaleElAdminRecibeLaTemporalParaDarlaEnPersona() {
        var dto = prepararRegistroPorAdmin(null);
        when(generadorPassword.generar()).thenReturn("Kx7mQ2pR9taB");
        when(notificacionClient.enviarYEsperar(eq(20L), anyString(), anyString())).thenReturn(false);

        AuthResponseDTO r = authService.registrarPorAdministrador(dto, new UsuarioAutenticado(5L, "ADMIN", "ADMINISTRADOR", null));

        assertThat(r.getCredencialesEnviadas()).isFalse();
        assertThat(r.getPasswordTemporal()).isEqualTo("Kx7mQ2pR9taB");
    }

    @Test
    void siElAdminEscribeLaContrasenaNoSeMandaCorreoPeroQuedaTemporal() {
        var dto = prepararRegistroPorAdmin("Docente2026x");

        AuthResponseDTO r = authService.registrarPorAdministrador(dto, new UsuarioAutenticado(5L, "ADMIN", "ADMINISTRADOR", null));

        verify(notificacionClient, never()).enviarYEsperar(any(), anyString(), anyString());
        verify(generadorPassword, never()).generar();
        assertThat(r.getCredencialesEnviadas()).isNull();
        org.mockito.ArgumentCaptor<Credencial> guardada = org.mockito.ArgumentCaptor.forClass(Credencial.class);
        verify(credencialRepository).saveAndFlush(guardada.capture());
        assertThat(guardada.getValue().isDebeCambiarPassword()).isTrue();
    }

    @Test
    void sinContrasenaTemporalNoSePuedeUsarEsteCamino() {
        prepararPerfilActivo();
        when(passwordEncoder.matches("buena", "hash")).thenReturn(true);

        assertThatThrownBy(() -> authService.cambiarPasswordTemporal(cambio("buena", "MiPropia2026"), cliente))
                .isInstanceOf(ValidacionException.class);
        verify(passwordEncoder, never()).encode(anyString());
    }

    @Test
    void restablecerUnaCuentaQueNoExisteEs404() {
        when(credencialRepository.findByUsuarioId(999L)).thenReturn(Optional.empty());
        RestablecerPasswordRequestDTO dto = new RestablecerPasswordRequestDTO();
        dto.setPasswordNueva("NuevaClave2026");

        assertThatThrownBy(() -> authService.restablecerPassword(999L, dto,
                new UsuarioAutenticado(5L, "ADMIN", "ADMINISTRADOR", null), cliente))
                .isInstanceOf(RecursoNoEncontradoException.class);
    }

    @Test
    void loginCorrectoReiniciaContadorQuitaBloqueoVencidoYRevisaAlertas() {
        credencial.setIntentosFallidos(2);
        credencial.setBloqueadaHasta(LocalDateTime.now().minusMinutes(1)); // ya vencio
        UsuarioRemotoResponseDTO perfil = new UsuarioRemotoResponseDTO();
        perfil.setEstado("ACTIVO");
        perfil.setTipoUsuario("ESTUDIANTE");
        when(credencialRepository.findByUsernameIgnoreCase("20520123")).thenReturn(Optional.of(credencial));
        when(passwordEncoder.matches("buena", "hash")).thenReturn(true);
        when(usuariosClient.buscarPorId(15L)).thenReturn(perfil);
        when(jwtService.nuevoJti()).thenReturn("jti-nuevo");
        when(jwtService.generar(eq("20520123"), eq(15L), eq("ESTUDIANTE"), eq("jti-nuevo"), eq(false), anyBoolean())).thenReturn("token");

        AuthResponseDTO respuesta = authService.login(login("buena"), cliente).sesion();

        assertThat(respuesta.getToken()).isEqualTo("token");
        assertThat(credencial.getIntentosFallidos()).isZero();
        assertThat(credencial.getBloqueadaHasta()).isNull();
        assertThat(credencial.getTokenActivo()).isEqualTo("jti-nuevo");
        verify(alertaSeguridadService).alIniciarSesion(eq(credencial), eq(cliente), any());
        verify(accesoService).registrar(15L, "20520123", ResultadoAcceso.EXITOSO, cliente);
    }
    // ---------- Correo sin verificar (contrato, seccion 8) ----------

    /** Ana con la contrasena correcta y su perfil ACTIVO; emailVerificado = lo que diga ms-usuarios. */
    private void anaConCorreo(Boolean emailVerificado) {
        when(credencialRepository.findByUsernameIgnoreCase("20520123")).thenReturn(Optional.of(credencial));
        when(passwordEncoder.matches("buena", "hash")).thenReturn(true);
        UsuarioRemotoResponseDTO perfil = new UsuarioRemotoResponseDTO();
        perfil.setId(15L);
        perfil.setEstado("ACTIVO");
        perfil.setTipoUsuario("ESTUDIANTE");
        perfil.setEmail("ana.torres@chilpancingo.tecnm.mx");
        perfil.setEmailVerificado(emailVerificado);
        when(usuariosClient.buscarPorId(15L)).thenReturn(perfil);
    }

    @Test
    void conElCorreoSinVerificarNoEntraYSeGuardaEnAccesos() {
        anaConCorreo(false);

        assertThatThrownBy(() -> authService.login(login("buena"), cliente))
                .isInstanceOf(mx.edu.itch.autenticacion.exception.EmailNoVerificadoException.class)
                .hasMessage("Confirma tu correo: te mandamos un codigo a a***@chilpancingo.tecnm.mx");
        verify(accesoService).registrar(15L, "20520123", ResultadoAcceso.EMAIL_NO_VERIFICADO, cliente);
        verify(jwtService, never()).generar(anyString(), any(), anyString(), anyString());
    }

    @Test
    void conLaVerificacionApagadaEntraAunqueNoHayaConfirmado() {
        ReflectionTestUtils.setField(authService, "emailObligatorio", false);
        anaConCorreo(false);
        when(jwtService.nuevoJti()).thenReturn("jti-nuevo");
        when(jwtService.generar(eq("20520123"), eq(15L), eq("ESTUDIANTE"), eq("jti-nuevo"), eq(false), anyBoolean())).thenReturn("token");

        assertThat(authService.login(login("buena"), cliente).sesion().getToken()).isEqualTo("token");
    }

    @Test
    void siMsUsuariosNoMandaElCampoSeTomaComoVerificado() {
        anaConCorreo(null); // ms-usuarios todavia sin la verificacion
        when(jwtService.nuevoJti()).thenReturn("jti-nuevo");
        when(jwtService.generar(eq("20520123"), eq(15L), eq("ESTUDIANTE"), eq("jti-nuevo"), eq(false), anyBoolean())).thenReturn("token");

        assertThat(authService.login(login("buena"), cliente).sesion().getToken()).isEqualTo("token");
    }

    @Test
    void elRegistroPublicoSinVerificarNoDaTokenYDiceAQuienSeMandoElCodigo() {
        var dto = new mx.edu.itch.autenticacion.dto.RegistroRequestDTO();
        dto.setNombre("Ana");
        dto.setTipoUsuario(Rol.ESTUDIANTE);
        dto.setPassword("MiClave2026");
        UsuarioRemotoResponseDTO perfil = new UsuarioRemotoResponseDTO();
        perfil.setId(15L);
        perfil.setEmail("ana.torres@chilpancingo.tecnm.mx");
        perfil.setEmailVerificado(false);
        when(registroMapper.calcularUsername(dto)).thenReturn("20520123");
        when(credencialRepository.findByUsernameIgnoreCase("20520123")).thenReturn(Optional.empty());
        when(registroMapper.toUsuarioRemoto(dto)).thenReturn(new mx.edu.itch.autenticacion.dto.UsuarioRemotoRequestDTO());
        when(usuariosClient.crear(any())).thenReturn(perfil);
        when(credencialRepository.findByUsuarioId(15L)).thenReturn(Optional.empty());
        when(credencialRepository.saveAndFlush(any())).thenAnswer(inv -> inv.getArgument(0));
        when(passwordEncoder.encode(anyString())).thenReturn("hash");

        AuthResponseDTO r = authService.registrarPublico(dto, cliente);

        assertThat(r.getToken()).isNull();
        assertThat(r.getRequiereVerificarEmail()).isTrue();
        assertThat(r.getEmailEnmascarado()).isEqualTo("a***@chilpancingo.tecnm.mx");
        assertThat(r.getMessage()).contains("codigo de 6 digitos");
        org.mockito.ArgumentCaptor<Credencial> guardada = org.mockito.ArgumentCaptor.forClass(Credencial.class);
        verify(credencialRepository).saveAndFlush(guardada.capture());
        assertThat(guardada.getValue().getTokenActivo()).isNull(); // no quedo ninguna sesion abierta
        verify(accesoService, never()).registrar(any(), anyString(), eq(ResultadoAcceso.EXITOSO), any());
    }

    @Test
    void lasCuentasQueCreaUnAdministradorNacenConElCorreoVerificado() {
        var dto = prepararRegistroPorAdmin("Temporal2026");

        authService.registrarPorAdministrador(dto, new UsuarioAutenticado(5L, "ADMIN", "ADMINISTRADOR", null));

        org.mockito.ArgumentCaptor<mx.edu.itch.autenticacion.dto.UsuarioRemotoRequestDTO> remoto =
                org.mockito.ArgumentCaptor.forClass(mx.edu.itch.autenticacion.dto.UsuarioRemotoRequestDTO.class);
        verify(usuariosClient).crear(remoto.capture());
        assertThat(remoto.getValue().getEmailVerificado()).isTrue();
    }

    @Test
    void elCorreoSeEnmascara() {
        assertThat(AuthService.enmascarar("ana.torres@chilpancingo.tecnm.mx")).isEqualTo("a***@chilpancingo.tecnm.mx");
        assertThat(AuthService.enmascarar(null)).isEqualTo("tu correo");
    }
    // ---------- Login en dos pasos (contrato, seccion 8) ----------

    @Test
    void conDosPasosElLoginNoDaTokenSinoUnDesafio() {
        anaConCorreo(true);
        credencial.setDosPasosActivo(true);
        when(dosPasosService.crearDesafio(credencial)).thenReturn("desafio-al-azar");

        AuthService.ResultadoLogin r = authService.login(login("buena"), cliente);

        assertThat(r.sesion()).isNull();
        assertThat(r.dosPasos().requiereDosPasos()).isTrue();
        assertThat(r.dosPasos().desafio()).isEqualTo("desafio-al-azar");
        verify(jwtService, never()).generar(anyString(), any(), anyString(), anyString());
    }

    private mx.edu.itch.autenticacion.dto.LoginDosPasosRequestDTO segundoPaso(String codigo) {
        var dto = new mx.edu.itch.autenticacion.dto.LoginDosPasosRequestDTO();
        dto.setDesafio("desafio-al-azar");
        dto.setCodigo(codigo);
        credencial.setDosPasosActivo(true);
        when(dosPasosService.buscarPorDesafio("desafio-al-azar")).thenReturn(Optional.of(credencial));
        return dto;
    }

    @Test
    void conElCodigoCorrectoEntraYElTokenDiceDosPasos() {
        var dto = segundoPaso("123456");
        when(dosPasosService.revisarCodigo(credencial, "123456")).thenReturn(DosPasosService.ResultadoCodigo.APP);
        when(jwtService.nuevoJti()).thenReturn("jti-nuevo");
        when(jwtService.generar(eq("20520123"), eq(15L), eq("ESTUDIANTE"), eq("jti-nuevo"), eq(true), anyBoolean())).thenReturn("token-2fa");

        AuthResponseDTO r = authService.loginDosPasos(dto, cliente);

        assertThat(r.getToken()).isEqualTo("token-2fa");
        assertThat(r.getDosPasos()).isTrue();
        verify(dosPasosService).limpiarDesafio(credencial); // el desafio ya no sirve otra vez
        verify(accesoService).registrar(15L, "20520123", ResultadoAcceso.EXITOSO, cliente);
    }

    @Test
    void conUnCodigoDeRespaldoTambienEntraYQuedaEnAccesos() {
        var dto = segundoPaso("ABCDE-FGHJK");
        when(dosPasosService.revisarCodigo(credencial, "ABCDE-FGHJK")).thenReturn(DosPasosService.ResultadoCodigo.RESPALDO);
        when(jwtService.nuevoJti()).thenReturn("jti-nuevo");
        when(jwtService.generar(eq("20520123"), eq(15L), eq("ESTUDIANTE"), eq("jti-nuevo"), eq(true), anyBoolean())).thenReturn("token-2fa");

        authService.loginDosPasos(dto, cliente);

        verify(accesoService).registrar(15L, "20520123", ResultadoAcceso.DOS_PASOS_RESPALDO, cliente);
    }

    @Test
    void unCodigoMaloCuentaComoIntentoFallido() {
        var dto = segundoPaso("000000");
        credencial.setIntentosFallidos(2);
        when(dosPasosService.revisarCodigo(credencial, "000000")).thenReturn(DosPasosService.ResultadoCodigo.INCORRECTO);

        assertThatThrownBy(() -> authService.loginDosPasos(dto, cliente))
                .isInstanceOf(NoAutenticadoException.class)
                .hasMessage("Codigo incorrecto");
        assertThat(credencial.getIntentosFallidos()).isEqualTo(3);
        assertThat(credencial.getDesafioIntentos()).isEqualTo(1);
        verify(accesoService).registrar(15L, "20520123", ResultadoAcceso.DOS_PASOS_INCORRECTO, cliente);
    }

    @Test
    void unDesafioVencidoPideVolverAEscribirLaContrasena() {
        var dto = segundoPaso("123456");
        when(dosPasosService.desafioVencido(credencial)).thenReturn(true);

        assertThatThrownBy(() -> authService.loginDosPasos(dto, cliente))
                .isInstanceOf(NoAutenticadoException.class)
                .hasMessageContaining("vuelve a escribir");
        verify(dosPasosService, never()).revisarCodigo(any(), anyString());
    }

    @Test
    void siSuRolLoTieneObligatorioYNoLoActivoLaRespuestaLoDice() {
        anaConCorreo(true);
        when(dosPasosObligatorio.aplica("ESTUDIANTE")).thenReturn(true);
        when(jwtService.nuevoJti()).thenReturn("jti-nuevo");
        when(jwtService.generar(eq("20520123"), eq(15L), eq("ESTUDIANTE"), eq("jti-nuevo"), eq(false), anyBoolean())).thenReturn("token");

        AuthResponseDTO r = authService.login(login("buena"), cliente).sesion();

        assertThat(r.getRequiereActivarDosPasos()).isTrue();
        assertThat(r.getDosPasos()).isFalse();
    }
    // ---------- Entrar con llave de acceso (contrato, seccion 8) ----------

    private void perfilDeAna(String estado) {
        UsuarioRemotoResponseDTO perfil = new UsuarioRemotoResponseDTO();
        perfil.setId(15L);
        perfil.setEstado(estado);
        perfil.setTipoUsuario("ESTUDIANTE");
        perfil.setEmailVerificado(true);
        when(usuariosClient.buscarPorId(15L)).thenReturn(perfil);
    }

    @Test
    void conLlaveEntraSinContrasenaYElTokenDiceDosPasos() {
        perfilDeAna("ACTIVO");
        when(jwtService.nuevoJti()).thenReturn("jti-llave");
        when(jwtService.generar(eq("20520123"), eq(15L), eq("ESTUDIANTE"), eq("jti-llave"), eq(true), anyBoolean())).thenReturn("token-llave");

        AuthResponseDTO r = authService.entrarConLlave(credencial, cliente);

        assertThat(r.getToken()).isEqualTo("token-llave");
        assertThat(r.getDosPasos()).isTrue();
        verify(accesoService).registrar(15L, "20520123", ResultadoAcceso.LLAVE_ACCESO, cliente);
    }

    @Test
    void conLlaveTambienRespetaElBloqueo() {
        credencial.setBloqueadaHasta(LocalDateTime.now().plusMinutes(10));

        assertThatThrownBy(() -> authService.entrarConLlave(credencial, cliente))
                .isInstanceOf(CuentaBloqueadaException.class);
        verify(jwtService, never()).nuevoJti();
    }

    @Test
    void conLlaveUnaCuentaInactivaNoEntra() {
        perfilDeAna("INACTIVO");

        assertThatThrownBy(() -> authService.entrarConLlave(credencial, cliente))
                .isInstanceOf(mx.edu.itch.autenticacion.exception.SinPermisoException.class);
    }

    @Test
    void conUnaLlaveYaNoLePideActivarElDosPasos() {
        anaConCorreo(true);
        when(dosPasosObligatorio.aplica("ESTUDIANTE")).thenReturn(true);
        when(llaveAccesoRepository.countByUsuarioId(15L)).thenReturn(1L);
        when(jwtService.nuevoJti()).thenReturn("jti-nuevo");
        when(jwtService.generar(eq("20520123"), eq(15L), eq("ESTUDIANTE"), eq("jti-nuevo"), eq(false), anyBoolean())).thenReturn("token");

        AuthResponseDTO r = authService.login(login("buena"), cliente).sesion();

        assertThat(r.getRequiereActivarDosPasos()).isFalse();
    }
}
