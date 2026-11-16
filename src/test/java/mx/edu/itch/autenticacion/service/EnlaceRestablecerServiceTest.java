package mx.edu.itch.autenticacion.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.LocalDateTime;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import mx.edu.itch.autenticacion.client.NotificacionClient;
import mx.edu.itch.autenticacion.config.DatosCliente;
import mx.edu.itch.autenticacion.config.UsuarioAutenticado;
import mx.edu.itch.autenticacion.dto.RestablecerConEnlaceRequestDTO;
import mx.edu.itch.autenticacion.entity.Credencial;
import mx.edu.itch.autenticacion.exception.ServicioNoDisponibleException;
import mx.edu.itch.autenticacion.exception.ValidacionException;
import mx.edu.itch.autenticacion.repository.CredencialRepository;

@ExtendWith(MockitoExtension.class)
class EnlaceRestablecerServiceTest {

    @Mock
    CredencialRepository credencialRepository;
    @Mock
    NotificacionClient notificacionClient;
    @Mock
    PasswordEncoder passwordEncoder;
    @Mock
    PoliticaPassword politicaPassword;
    @Mock
    AlertaSeguridadService alertaSeguridadService;

    EnlaceRestablecerService service;
    Credencial credencial;
    final DatosCliente cliente = new DatosCliente("192.168.1.50", "Chrome");
    final UsuarioAutenticado admin = new UsuarioAutenticado(5L, "ADMIN", "ADMINISTRADOR", null);

    @BeforeEach
    void preparar() {
        service = new EnlaceRestablecerService(credencialRepository, notificacionClient, passwordEncoder,
                politicaPassword, alertaSeguridadService, 15, "http://localhost:5173/");
        credencial = new Credencial();
        credencial.setUsuarioId(15L);
        credencial.setUsername("20520123");
        credencial.setPasswordHash("hash");
    }

    /** Manda el enlace y devuelve el token que iba en el correo. */
    private String mandarEnlace() {
        when(credencialRepository.findByUsuarioId(15L)).thenReturn(Optional.of(credencial));
        when(notificacionClient.enviarYEsperar(eq(15L), anyString(), anyString())).thenReturn(true);
        service.enviar(15L, admin);
        ArgumentCaptor<String> mensaje = ArgumentCaptor.forClass(String.class);
        verify(notificacionClient).enviarYEsperar(eq(15L), anyString(), mensaje.capture());
        // El enlace va clicable (HTML) porque ms-notificaciones manda el mensaje como HTML
        Matcher m = Pattern.compile("<a href=\"http://localhost:5173/restablecer\\?token=([A-Za-z0-9_-]+)\">").matcher(mensaje.getValue());
        assertThat(m.find()).isTrue();
        return m.group(1);
    }

    private RestablecerConEnlaceRequestDTO peticion(String token, String nueva) {
        RestablecerConEnlaceRequestDTO dto = new RestablecerConEnlaceRequestDTO();
        dto.setToken(token);
        dto.setPasswordNueva(nueva);
        return dto;
    }

    @Test
    void elCorreoLlevaElEnlaceYSoloSeGuardaLaHuella() {
        String token = mandarEnlace();

        assertThat(credencial.getRestablecerHash()).isEqualTo(EnlaceRestablecerService.huella(token)).isNotEqualTo(token);
        assertThat(credencial.getRestablecerExpira()).isBetween(LocalDateTime.now().plusMinutes(14), LocalDateTime.now().plusMinutes(16));
    }

    @Test
    void siElCorreoNoSaleSeBorraElEnlaceYResponde503() {
        when(credencialRepository.findByUsuarioId(15L)).thenReturn(Optional.of(credencial));
        when(notificacionClient.enviarYEsperar(eq(15L), anyString(), anyString())).thenReturn(false);

        assertThatThrownBy(() -> service.enviar(15L, admin)).isInstanceOf(ServicioNoDisponibleException.class);
        assertThat(credencial.getRestablecerHash()).isNull();
    }

    @Test
    void conElEnlacePoneLaNuevaYElEnlaceYaNoSirveOtraVez() {
        String token = mandarEnlace();
        credencial.setDebeCambiarPassword(true);
        credencial.setTokenActivo("jti");
        when(credencialRepository.findByRestablecerHash(EnlaceRestablecerService.huella(token))).thenReturn(Optional.of(credencial));
        when(passwordEncoder.matches("MiPropia2026", "hash")).thenReturn(false);
        when(passwordEncoder.encode("MiPropia2026")).thenReturn("hash-nuevo");

        service.restablecer(peticion(token, "MiPropia2026"), cliente);

        assertThat(credencial.getPasswordHash()).isEqualTo("hash-nuevo");
        assertThat(credencial.getRestablecerHash()).isNull(); // un solo uso
        assertThat(credencial.isDebeCambiarPassword()).isFalse();
        assertThat(credencial.getTokenActivo()).isNull(); // cierra la sesion abierta
        verify(politicaPassword).validar("MiPropia2026", "20520123");
        verify(alertaSeguridadService).passwordCambiada(credencial, cliente);
    }

    @Test
    void enlaceVencidoNoSirve() {
        credencial.setRestablecerHash(EnlaceRestablecerService.huella("viejo"));
        credencial.setRestablecerExpira(LocalDateTime.now().minusMinutes(1));
        when(credencialRepository.findByRestablecerHash(EnlaceRestablecerService.huella("viejo"))).thenReturn(Optional.of(credencial));

        assertThatThrownBy(() -> service.restablecer(peticion("viejo", "MiPropia2026"), cliente))
                .isInstanceOf(ValidacionException.class);
        verify(passwordEncoder, never()).encode(anyString());
    }

    @Test
    void tokenInventadoNoSirve() {
        when(credencialRepository.findByRestablecerHash(anyString())).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.restablecer(peticion("inventado", "MiPropia2026"), cliente))
                .isInstanceOf(ValidacionException.class)
                .hasMessageStartingWith("El enlace no sirve o ya vencio");
    }
}
