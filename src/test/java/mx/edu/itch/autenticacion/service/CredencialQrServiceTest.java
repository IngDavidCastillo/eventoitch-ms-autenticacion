package mx.edu.itch.autenticacion.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import mx.edu.itch.autenticacion.client.UsuariosClient;
import mx.edu.itch.autenticacion.dto.CredencialQrDTOs.VerificacionQrDTO;
import mx.edu.itch.autenticacion.dto.UsuarioRemotoResponseDTO;

/** QR de identidad: firma, vigencia de 2 minutos, cuenta inactiva y codigos falsos. */
class CredencialQrServiceTest {

    private static final String SECRETO = "una-llave-de-prueba-muy-larga-con-mas-de-32-caracteres!";
    private final UsuariosClient usuarios = mock(UsuariosClient.class);
    private final Instant ahora = Instant.parse("2026-12-07T15:00:00Z");

    private CredencialQrService servicio(Instant cuando) {
        return new CredencialQrService(SECRETO, 120, usuarios, Clock.fixed(cuando, ZoneOffset.UTC));
    }

    private UsuarioRemotoResponseDTO perfil(String estado) {
        UsuarioRemotoResponseDTO u = new UsuarioRemotoResponseDTO();
        u.setId(15L);
        u.setNombre("Ana");
        u.setApellidos("Lopez");
        u.setTipoUsuario("ESTUDIANTE");
        u.setNumeroControl("21520001");
        u.setEstado(estado);
        u.setEmail("ana@ejemplo.com");
        return u;
    }

    @BeforeEach
    void datos() {
        when(usuarios.buscarPorId(15L)).thenReturn(perfil("ACTIVO"));
    }

    @Test
    void codigoRecienEmitidoEsValidoYNoTraeCorreo() {
        String codigo = servicio(ahora).emitir(15L).codigo();
        VerificacionQrDTO r = servicio(ahora.plusSeconds(60)).verificar(codigo);
        assertThat(r.valido()).isTrue();
        assertThat(r.motivo()).isEqualTo("VALIDO");
        assertThat(r.persona().nombre()).isEqualTo("Ana");
        assertThat(r.persona().numeroControl()).isEqualTo("21520001");
        assertThat(r.persona().toString()).doesNotContain("ana@ejemplo.com");
    }

    @Test
    void despuesDeDosMinutosVence() {
        String codigo = servicio(ahora).emitir(15L).codigo();
        assertThat(servicio(ahora.plusSeconds(120)).verificar(codigo).motivo()).isEqualTo("VENCIDO");
    }

    @Test
    void cambiarElIdOLaFechaRompeLaFirma() {
        String codigo = servicio(ahora).emitir(15L).codigo();
        String[] p = codigo.split("\\.");
        assertThat(servicio(ahora).verificar("16." + p[1] + "." + p[2]).motivo()).isEqualTo("INVALIDO");
        assertThat(servicio(ahora).verificar(p[0] + "." + (Long.parseLong(p[1]) + 3600) + "." + p[2]).motivo())
                .isEqualTo("INVALIDO");
        assertThat(servicio(ahora).verificar("15").motivo()).isEqualTo("INVALIDO");
        assertThat(servicio(ahora).verificar("basura.x.@@@").motivo()).isEqualTo("INVALIDO");
        assertThat(servicio(ahora).verificar(null).motivo()).isEqualTo("INVALIDO");
    }

    @Test
    void otraLlaveNoLoAcepta() {
        String codigo = servicio(ahora).emitir(15L).codigo();
        CredencialQrService otro = new CredencialQrService(SECRETO + "x", 120, usuarios,
                Clock.fixed(ahora, ZoneOffset.UTC));
        assertThat(otro.verificar(codigo).valido()).isFalse();
    }

    @Test
    void cuentaInactivaNoEsValida() {
        String codigo = servicio(ahora).emitir(15L).codigo();
        when(usuarios.buscarPorId(15L)).thenReturn(perfil("INACTIVO"));
        VerificacionQrDTO r = servicio(ahora).verificar(codigo);
        assertThat(r.valido()).isFalse();
        assertThat(r.motivo()).isEqualTo("INACTIVO");
    }
}
