package mx.edu.itch.autenticacion.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import mx.edu.itch.autenticacion.client.NotificacionClient;
import mx.edu.itch.autenticacion.client.UsuariosClient;
import mx.edu.itch.autenticacion.config.DatosCliente;
import mx.edu.itch.autenticacion.dto.UsuarioRemotoResponseDTO;
import mx.edu.itch.autenticacion.entity.Acceso;
import mx.edu.itch.autenticacion.entity.Credencial;
import mx.edu.itch.autenticacion.entity.ResultadoAcceso;
import mx.edu.itch.autenticacion.repository.AccesoRepository;

/** Cuando se mandan las alertas 4, 5 y 6 (contrato, seccion 8). */
@ExtendWith(MockitoExtension.class)
class AlertaSeguridadServiceTest {

    static final String CHROME_WINDOWS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0 Safari/537.36";
    static final String FIREFOX_ANDROID = "Mozilla/5.0 (Android 14; Mobile) Gecko/130.0 Firefox/130.0";

    @Mock
    NotificacionClient notificacionClient;
    @Mock
    AccesoRepository accesoRepository;
    @Mock
    UsuariosClient usuariosClient;

    @InjectMocks
    AlertaSeguridadService alertas;

    Credencial credencial;
    final LocalDateTime ahora = LocalDateTime.now();

    @BeforeEach
    void preparar() {
        ReflectionTestUtils.setField(alertas, "expiracionSegundos", 28800L);
        credencial = new Credencial();
        credencial.setUsuarioId(15L);
        credencial.setUsername("20520123");
    }

    private Acceso accesoAnterior(String ip, String navegador) {
        Acceso a = new Acceso();
        a.setIp(ip);
        a.setNavegador(navegador);
        return a;
    }

    @Test
    void enElPrimerLoginNoSeAvisa() {
        when(accesoRepository.findFirstByUsuarioIdAndResultadoOrderByFechaDesc(15L, ResultadoAcceso.EXITOSO))
                .thenReturn(Optional.empty());

        alertas.alIniciarSesion(credencial, new DatosCliente("10.0.0.1", CHROME_WINDOWS), ahora);

        verify(notificacionClient, never()).enviar(anyLong(), anyString(), anyString());
    }

    @Test
    void desdeUnLugarConocidoNoSeAvisa() {
        when(accesoRepository.findFirstByUsuarioIdAndResultadoOrderByFechaDesc(15L, ResultadoAcceso.EXITOSO))
                .thenReturn(Optional.of(accesoAnterior("10.0.0.1", CHROME_WINDOWS)));
        when(accesoRepository.existsByUsuarioIdAndResultadoAndIpAndNavegador(15L, ResultadoAcceso.EXITOSO,
                "10.0.0.1", CHROME_WINDOWS)).thenReturn(true);

        alertas.alIniciarSesion(credencial, new DatosCliente("10.0.0.1", CHROME_WINDOWS), ahora);

        verify(notificacionClient, never()).enviar(anyLong(), anyString(), anyString());
    }

    @Test
    void alerta4NuevoDispositivo() {
        when(accesoRepository.findFirstByUsuarioIdAndResultadoOrderByFechaDesc(15L, ResultadoAcceso.EXITOSO))
                .thenReturn(Optional.of(accesoAnterior("10.0.0.1", CHROME_WINDOWS)));
        when(accesoRepository.existsByUsuarioIdAndResultadoAndIpAndNavegador(15L, ResultadoAcceso.EXITOSO,
                "10.0.0.9", FIREFOX_ANDROID)).thenReturn(false);

        alertas.alIniciarSesion(credencial, new DatosCliente("10.0.0.9", FIREFOX_ANDROID), ahora);

        verify(notificacionClient).enviar(eq(15L), eq("Alerta de seguridad: nuevo inicio de sesión"), anyString());
    }

    @Test
    void alerta5SesionAbiertaEnOtroLugarMandaUnSoloCorreo() {
        credencial.setTokenActivo("jti-viejo");
        credencial.setUltimaActividad(ahora.minusMinutes(20));
        when(accesoRepository.findFirstByUsuarioIdAndResultadoOrderByFechaDesc(15L, ResultadoAcceso.EXITOSO))
                .thenReturn(Optional.of(accesoAnterior("10.0.0.1", CHROME_WINDOWS)));

        alertas.alIniciarSesion(credencial, new DatosCliente("10.0.0.9", FIREFOX_ANDROID), ahora);

        verify(notificacionClient, times(1)).enviar(anyLong(), anyString(), anyString());
        verify(notificacionClient).enviar(eq(15L),
                eq("Alerta de seguridad: se inició sesión con tu cuenta en otro lugar"), anyString());
    }

    @Test
    void sesionViejaDeHaceMasDe8HorasNoCuentaComoAbierta() {
        credencial.setTokenActivo("jti-viejo");
        credencial.setUltimaActividad(ahora.minusHours(9));
        when(accesoRepository.findFirstByUsuarioIdAndResultadoOrderByFechaDesc(15L, ResultadoAcceso.EXITOSO))
                .thenReturn(Optional.of(accesoAnterior("10.0.0.1", CHROME_WINDOWS)));
        when(accesoRepository.existsByUsuarioIdAndResultadoAndIpAndNavegador(15L, ResultadoAcceso.EXITOSO,
                "10.0.0.1", CHROME_WINDOWS)).thenReturn(true);

        alertas.alIniciarSesion(credencial, new DatosCliente("10.0.0.1", CHROME_WINDOWS), ahora);

        verify(notificacionClient, never()).enviar(anyLong(), anyString(), anyString());
    }

    @Test
    void alerta6AvisaALosDemasAdministradoresActivos() {
        UsuarioRemotoResponseDTO admin5 = new UsuarioRemotoResponseDTO();
        admin5.setId(5L);
        UsuarioRemotoResponseDTO nuevo = new UsuarioRemotoResponseDTO();
        nuevo.setId(20L);
        when(usuariosClient.listarActivosPorTipo("ADMINISTRADOR")).thenReturn(List.of(admin5, nuevo));

        alertas.nuevoAdministrador(20L, "RFC123", 5L);

        verify(notificacionClient).enviar(eq(5L), eq("Alerta de seguridad: nuevo administrador"), anyString());
        verify(notificacionClient, never()).enviar(eq(20L), anyString(), anyString());
    }

    @Test
    void describeElNavegador() {
        assertThat(AlertaSeguridadService.describir(CHROME_WINDOWS)).isEqualTo("Chrome en Windows");
        assertThat(AlertaSeguridadService.describir(FIREFOX_ANDROID)).isEqualTo("Firefox en Android");
        assertThat(AlertaSeguridadService.describir(
                "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0 Safari/537.36 Edg/130.0")).isEqualTo("Edge en Windows");
        assertThat(AlertaSeguridadService.describir(null)).isEqualTo("navegador desconocido");
    }
}
