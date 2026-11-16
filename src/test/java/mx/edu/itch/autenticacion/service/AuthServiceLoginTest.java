package mx.edu.itch.autenticacion.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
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

    @InjectMocks
    AuthService authService;

    final DatosCliente cliente = new DatosCliente("192.168.1.50", "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0");
    Credencial credencial;

    @BeforeEach
    void preparar() {
        ReflectionTestUtils.setField(authService, "intentosMaximos", 5);
        ReflectionTestUtils.setField(authService, "bloqueoMinutos", 15L);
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
        when(jwtService.generar("20520123", 15L, "ESTUDIANTE", "jti-nuevo")).thenReturn("token");

        AuthResponseDTO respuesta = authService.cambiarPasswordTemporal(cambio("Temporal2026", "MiPropia2026"), cliente);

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
        when(jwtService.generar("20520123", 15L, "ESTUDIANTE", "jti-nuevo")).thenReturn("token");

        AuthResponseDTO respuesta = authService.login(login("buena"), cliente).sesion();

        assertThat(respuesta.getToken()).isEqualTo("token");
        assertThat(credencial.getIntentosFallidos()).isZero();
        assertThat(credencial.getBloqueadaHasta()).isNull();
        assertThat(credencial.getTokenActivo()).isEqualTo("jti-nuevo");
        verify(alertaSeguridadService).alIniciarSesion(eq(credencial), eq(cliente), any());
        verify(accesoService).registrar(15L, "20520123", ResultadoAcceso.EXITOSO, cliente);
    }
}
