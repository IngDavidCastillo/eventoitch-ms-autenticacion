package mx.edu.itch.autenticacion.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.verify;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import mx.edu.itch.autenticacion.config.DosPasosObligatorio;
import mx.edu.itch.autenticacion.config.UsuarioAutenticado;
import mx.edu.itch.autenticacion.dto.CodigosRespaldoDTO;
import mx.edu.itch.autenticacion.dto.DosPasosInicioDTO;
import mx.edu.itch.autenticacion.entity.CodigoRespaldo;
import mx.edu.itch.autenticacion.entity.Credencial;
import mx.edu.itch.autenticacion.entity.Rol;
import mx.edu.itch.autenticacion.exception.ConflictoException;
import mx.edu.itch.autenticacion.exception.SinPermisoException;
import mx.edu.itch.autenticacion.exception.ValidacionException;
import mx.edu.itch.autenticacion.repository.CodigoRespaldoRepository;
import mx.edu.itch.autenticacion.repository.CredencialRepository;

/**
 * Verificacion en dos pasos (contrato, seccion 8): activar, codigos de respaldo, no reusar codigos, desactivar
 * y el desafio del login. Sin base de datos: los codigos de respaldo se guardan en una lista.
 */
@ExtendWith(MockitoExtension.class)
class DosPasosServiceTest {

    static final Instant AHORA = Instant.parse("2026-11-21T18:00:00Z");

    @Mock
    CredencialRepository credencialRepository;
    @Mock
    CodigoRespaldoRepository codigoRespaldoRepository;
    @Mock
    AlertaSeguridadService alertas;

    final CifradoSecreto cifrado = new CifradoSecreto("pRueba-Kx7mQ2pR9taB-llave-de-pruebas-larga");
    final List<CodigoRespaldo> respaldos = new ArrayList<>();
    DosPasosService service;
    Credencial ana;
    final UsuarioAutenticado sesionAna = new UsuarioAutenticado(15L, "20520123", "ESTUDIANTE", "jti");

    @BeforeEach
    void preparar() {
        service = nuevoServicio(AHORA);
        ana = new Credencial();
        ana.setUsuarioId(15L);
        ana.setUsername("20520123");
        ana.setRol(Rol.ESTUDIANTE);
        ana.setPasswordHash(new BCryptPasswordEncoder(4).encode("MiClave2026"));
        lenient().when(credencialRepository.findByUsuarioId(15L)).thenReturn(Optional.of(ana));
        lenient().when(credencialRepository.save(any(Credencial.class))).thenAnswer(inv -> inv.getArgument(0));
        lenient().when(codigoRespaldoRepository.save(any(CodigoRespaldo.class))).thenAnswer(inv -> {
            CodigoRespaldo c = inv.getArgument(0);
            if (!respaldos.contains(c)) {
                respaldos.add(c);
            }
            return c;
        });
        lenient().when(codigoRespaldoRepository.findByUsuarioIdAndUsadoEnIsNull(anyLong()))
                .thenAnswer(inv -> respaldos.stream().filter(c -> c.getUsadoEn() == null).toList());
        lenient().doAnswer(inv -> {
            respaldos.clear();
            return null;
        }).when(codigoRespaldoRepository).deleteByUsuarioId(anyLong());
    }

    private DosPasosService nuevoServicio(Instant ahora) {
        return new DosPasosService(credencialRepository, codigoRespaldoRepository, cifrado,
                new DosPasosObligatorio("ADMINISTRADOR,ORGANIZADOR"), new BCryptPasswordEncoder(4), alertas,
                "EventoITCH", false, Clock.fixed(ahora, ZoneId.of("America/Mexico_City")));
    }

    /** El codigo que mostraria la app en este momento (con el secreto que se guardo cifrado). */
    private String codigoDeLaApp(Instant cuando) {
        byte[] secreto = cifrado.descifrar(ana.getDosPasosSecreto());
        return Totp.codigo(secreto, Totp.paso(cuando.getEpochSecond()));
    }

    private CodigosRespaldoDTO activarAna() {
        service.iniciar(sesionAna);
        return service.activar(sesionAna, codigoDeLaApp(AHORA), null);
    }

    // ---------- Activar ----------

    @Test
    void iniciarDaElSecretoYLaDireccionDelQrSinActivarlo() {
        DosPasosInicioDTO inicio = service.iniciar(sesionAna);

        assertThat(inicio.secreto()).matches("[A-Z2-7]{32}");
        assertThat(inicio.otpauthUrl()).startsWith("otpauth://totp/EventoITCH:20520123?secret=" + inicio.secreto())
                .contains("issuer=EventoITCH");
        assertThat(ana.getDosPasosSecreto()).doesNotContain(inicio.secreto()); // se guarda cifrado
        assertThat(ana.isDosPasosActivo()).isFalse();
    }

    @Test
    void conElPrimerCodigoCorrectoSeActivaYDaDiezCodigosDeRespaldo() {
        CodigosRespaldoDTO codigos = activarAna();

        assertThat(ana.isDosPasosActivo()).isTrue();
        assertThat(codigos.codigosRespaldo()).hasSize(10).allMatch(c -> c.matches("[A-Z2-9]{5}-[A-Z2-9]{5}"));
        assertThat(respaldos).hasSize(10).allMatch(c -> c.getCodigoHash().startsWith("$2")); // BCrypt
        verify(alertas).dosPasos(eq(ana), anyString(), any());
    }

    @Test
    void conUnCodigoIncorrectoNoSeActiva() {
        service.iniciar(sesionAna);
        String malo = codigoDeLaApp(AHORA).equals("000000") ? "111111" : "000000";

        assertThatThrownBy(() -> service.activar(sesionAna, malo, null)).isInstanceOf(ValidacionException.class);
        assertThat(ana.isDosPasosActivo()).isFalse();
    }

    @Test
    void siYaEstaActivoNoSePuedeIniciarOtraVez() {
        activarAna();

        assertThatThrownBy(() -> service.iniciar(sesionAna)).isInstanceOf(ConflictoException.class);
    }

    // ---------- Codigos en el login ----------

    @Test
    void elMismoCodigoDeLaAppNoSirveDosVeces() {
        activarAna(); // uso el codigo de este paso para activar
        service = nuevoServicio(AHORA.plusSeconds(30));
        String siguiente = codigoDeLaApp(AHORA.plusSeconds(30));

        assertThat(service.revisarCodigo(ana, siguiente)).isEqualTo(DosPasosService.ResultadoCodigo.APP);
        assertThat(service.revisarCodigo(ana, siguiente)).isEqualTo(DosPasosService.ResultadoCodigo.INCORRECTO);
    }

    @Test
    void unCodigoDeRespaldoSirveUnaSolaVezConOSinGuion() {
        String codigo = activarAna().codigosRespaldo().get(3);

        assertThat(service.revisarCodigo(ana, codigo.toLowerCase())).isEqualTo(DosPasosService.ResultadoCodigo.RESPALDO);
        assertThat(service.revisarCodigo(ana, codigo.replace("-", ""))).isEqualTo(DosPasosService.ResultadoCodigo.INCORRECTO);
        assertThat(respaldos.stream().filter(c -> c.getUsadoEn() != null)).hasSize(1);
    }

    @Test
    void elDesafioVenceALosCincoMinutos() {
        String desafio = service.crearDesafio(ana);

        assertThat(ana.getDesafioHash()).isEqualTo(DosPasosService.huella(desafio)).isNotEqualTo(desafio);
        assertThat(service.desafioVencido(ana)).isFalse();
        assertThat(nuevoServicio(AHORA.plusSeconds(5 * 60 + 1)).desafioVencido(ana)).isTrue();
    }

    @Test
    void elDesafioSeAnulaConCincoIntentos() {
        service.crearDesafio(ana);
        ana.setDesafioIntentos(5);

        assertThat(service.desafioVencido(ana)).isTrue();
    }

    // ---------- Desactivar ----------

    @Test
    void unEstudianteLoPuedeDesactivarConSuContrasenaYUnCodigo() {
        activarAna();
        service = nuevoServicio(AHORA.plusSeconds(30));

        service.desactivar(sesionAna, "MiClave2026", codigoDeLaApp(AHORA.plusSeconds(30)), null);

        assertThat(ana.isDosPasosActivo()).isFalse();
        assertThat(ana.getDosPasosSecreto()).isNull();
        assertThat(respaldos).isEmpty();
    }

    @Test
    void unAdministradorNoLoPuedeDesactivar() {
        activarAna();
        ana.setRol(Rol.ADMINISTRADOR);

        assertThatThrownBy(() -> service.desactivar(sesionAna, "MiClave2026", "123456", null))
                .isInstanceOf(SinPermisoException.class);
        assertThat(ana.isDosPasosActivo()).isTrue();
    }

    @Test
    void elAdministradorSeLoQuitaAQuienPerdioElCelularYLeCierraLaSesion() {
        activarAna();
        ana.setTokenActivo("jti");

        service.quitarPorAdministrador(15L, new UsuarioAutenticado(1L, "ADMIN", "ADMINISTRADOR", "x", true), null);

        assertThat(ana.isDosPasosActivo()).isFalse();
        assertThat(ana.getTokenActivo()).isNull();
    }

    @Test
    void quitarloAQuienNoLoTieneResponde409() {
        assertThatThrownBy(() -> service.quitarPorAdministrador(15L,
                new UsuarioAutenticado(1L, "ADMIN", "ADMINISTRADOR", "x", true), null))
                .isInstanceOf(ConflictoException.class);
    }
}
