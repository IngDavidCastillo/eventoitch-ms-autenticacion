package mx.edu.itch.autenticacion.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import mx.edu.itch.autenticacion.config.DatosCliente;
import mx.edu.itch.autenticacion.config.LimitadorPorIp;
import mx.edu.itch.autenticacion.config.UsuarioAutenticado;
import mx.edu.itch.autenticacion.config.WebAuthnConfig;
import mx.edu.itch.autenticacion.dto.AuthResponseDTO;
import mx.edu.itch.autenticacion.dto.LlaveAccesoDTOs.CrearLlaveRequestDTO;
import mx.edu.itch.autenticacion.dto.LlaveAccesoDTOs.LoginLlaveRequestDTO;
import mx.edu.itch.autenticacion.dto.LlaveAccesoDTOs.OpcionesResponseDTO;
import mx.edu.itch.autenticacion.entity.Credencial;
import mx.edu.itch.autenticacion.entity.LlaveAcceso;
import mx.edu.itch.autenticacion.entity.Rol;
import mx.edu.itch.autenticacion.exception.NoAutenticadoException;
import mx.edu.itch.autenticacion.exception.RecursoNoEncontradoException;
import mx.edu.itch.autenticacion.exception.SinPermisoException;
import mx.edu.itch.autenticacion.exception.ValidacionException;
import mx.edu.itch.autenticacion.repository.CredencialRepository;
import mx.edu.itch.autenticacion.repository.LlaveAccesoRepository;

/**
 * Llaves de acceso (contrato, seccion 8): crear una llave y entrar con ella, de punta a punta con la libreria de
 * Yubico y un autenticador virtual (AutenticadorVirtual). Las llaves se guardan en una lista en lugar de la base.
 */
@ExtendWith(MockitoExtension.class)
class LlaveAccesoServiceTest {

    static final String ORIGEN = "http://localhost:5173";
    static final Instant AHORA = Instant.parse("2026-11-21T18:00:00Z");
    static final DatosCliente CLIENTE = new DatosCliente("192.168.1.10",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36");

    @Mock
    LlaveAccesoRepository llaveRepository;
    @Mock
    CredencialRepository credencialRepository;
    @Mock
    AuthService authService;
    @Mock
    AlertaSeguridadService alertas;

    final List<LlaveAcceso> llaves = new ArrayList<>();
    final UsuarioAutenticado sesionAna = new UsuarioAutenticado(15L, "20520123", "ESTUDIANTE", "jti");
    Credencial ana;
    LlaveAccesoService service;
    AutenticadorVirtual celular;

    @BeforeEach
    void preparar() throws Exception {
        ana = new Credencial();
        ana.setUsuarioId(15L);
        ana.setUsername("20520123");
        ana.setRol(Rol.ESTUDIANTE);
        ana.setPasswordHash(new BCryptPasswordEncoder(4).encode("MiClave2026"));
        lenient().when(credencialRepository.findByUsuarioId(15L)).thenReturn(Optional.of(ana));
        lenient().when(credencialRepository.findByUsernameIgnoreCase("20520123")).thenReturn(Optional.of(ana));

        // La "base" de llaves es una lista
        lenient().when(llaveRepository.save(any(LlaveAcceso.class))).thenAnswer(inv -> {
            LlaveAcceso l = inv.getArgument(0);
            if (l.getId() == null) {
                l.setId((long) llaves.size() + 1);
                llaves.add(l);
            }
            return l;
        });
        lenient().when(llaveRepository.findByCredencialId(anyString())).thenAnswer(inv ->
                llaves.stream().filter(l -> l.getCredencialId().equals(inv.getArgument(0))).findFirst());
        lenient().when(llaveRepository.findByUsuarioIdOrderByFechaCreacionDesc(anyLong())).thenAnswer(inv ->
                llaves.stream().filter(l -> l.getUsuarioId().equals(inv.getArgument(0))).toList());
        lenient().when(llaveRepository.countByUsuarioId(anyLong())).thenAnswer(inv ->
                llaves.stream().filter(l -> l.getUsuarioId().equals(inv.getArgument(0))).count());
        lenient().when(llaveRepository.findById(anyLong())).thenAnswer(inv ->
                llaves.stream().filter(l -> l.getId().equals(inv.getArgument(0))).findFirst());

        var relyingParty = new WebAuthnConfig().relyingParty(
                new RepositorioLlavesWebAuthn(llaveRepository, credencialRepository), "localhost", ORIGEN, "EventoITCH");
        service = new LlaveAccesoService(relyingParty, llaveRepository, credencialRepository,
                new BCryptPasswordEncoder(4), authService, alertas, new LimitadorPorIp(),
                Clock.fixed(AHORA, ZoneId.of("America/Mexico_City")));
        celular = new AutenticadorVirtual("localhost", ORIGEN);
    }

    /** Crea la llave de Ana con el celular virtual. */
    private void crearLlave() throws Exception {
        OpcionesResponseDTO opciones = service.opcionesParaCrear(sesionAna, "MiClave2026");
        Map<String, Object> respuesta = celular.crear(opciones.publicKey());
        service.crear(sesionAna, new CrearLlaveRequestDTO(opciones.solicitud(), respuesta, null), CLIENTE);
    }

    // ---------- Crear ----------

    @Test
    void conLaContrasenaCorrectaSeCreaLaLlaveYSoloSeGuardaLaPublica() throws Exception {
        crearLlave();

        assertThat(llaves).hasSize(1);
        LlaveAcceso llave = llaves.get(0);
        assertThat(llave.getUsuarioId()).isEqualTo(15L);
        assertThat(llave.getCredencialId()).isEqualTo(celular.credencialIdBase64());
        assertThat(llave.getLlavePublica()).isNotBlank();
        assertThat(llave.getNombre()).isEqualTo("Chrome en Windows"); // del navegador si no le pone nombre
        verify(alertas).dosPasos(eq(ana), anyString(), eq(CLIENTE)); // correo de aviso
    }

    @Test
    void lasOpcionesPidenHuellaYQueLaLlaveQuedeEnElDispositivo() {
        Map<String, Object> publicKey = service.opcionesParaCrear(sesionAna, "MiClave2026").publicKey();

        assertThat(publicKey).containsKeys("challenge", "rp", "user", "pubKeyCredParams");
        assertThat(publicKey.get("authenticatorSelection").toString())
                .contains("residentKey=required").contains("userVerification=required");
    }

    @Test
    void conLaContrasenaMalaNoDaOpciones() {
        assertThatThrownBy(() -> service.opcionesParaCrear(sesionAna, "otra")).isInstanceOf(ValidacionException.class);
    }

    @Test
    void siYaTieneDosPasosLaSesionDebeHaberEntradoConElCodigo() {
        ana.setDosPasosActivo(true);

        assertThatThrownBy(() -> service.opcionesParaCrear(sesionAna, "MiClave2026"))
                .isInstanceOf(SinPermisoException.class);
        UsuarioAutenticado conCodigo = new UsuarioAutenticado(15L, "20520123", "ESTUDIANTE", "jti", true);
        assertThat(service.opcionesParaCrear(conCodigo, "MiClave2026").publicKey()).isNotEmpty();
    }

    @Test
    void unaSolicitudSoloSirveUnaVez() throws Exception {
        OpcionesResponseDTO opciones = service.opcionesParaCrear(sesionAna, "MiClave2026");
        Map<String, Object> respuesta = celular.crear(opciones.publicKey());
        service.crear(sesionAna, new CrearLlaveRequestDTO(opciones.solicitud(), respuesta, null), CLIENTE);

        assertThatThrownBy(() -> service.crear(sesionAna,
                new CrearLlaveRequestDTO(opciones.solicitud(), respuesta, null), CLIENTE))
                .isInstanceOf(ValidacionException.class)
                .hasMessageContaining("vencio");
    }

    // ---------- Entrar ----------

    @Test
    void conLaLlaveSeEntraSinContrasena() throws Exception {
        crearLlave();
        AuthResponseDTO sesion = new AuthResponseDTO("token", "Bearer", 28800, 15L, Rol.ESTUDIANTE);
        when(authService.entrarConLlave(ana, CLIENTE)).thenReturn(sesion);

        OpcionesResponseDTO opciones = service.opcionesParaEntrar();
        AuthResponseDTO r = service.entrar(
                new LoginLlaveRequestDTO(opciones.solicitud(), celular.firmar(opciones.publicKey())), CLIENTE);

        assertThat(r).isSameAs(sesion);
        assertThat(llaves.get(0).getContador()).isEqualTo(1);
        assertThat(llaves.get(0).getUltimoUso()).isNotNull();
    }

    @Test
    void unaFirmaConOtraLlaveNoEntra() throws Exception {
        crearLlave();

        OpcionesResponseDTO opciones = service.opcionesParaEntrar();
        Map<String, Object> falsa = celular.firmar(opciones.publicKey(), AutenticadorVirtual.otraLlave());

        assertThatThrownBy(() -> service.entrar(new LoginLlaveRequestDTO(opciones.solicitud(), falsa), CLIENTE))
                .isInstanceOf(NoAutenticadoException.class);
        verify(authService, never()).entrarConLlave(any(), any());
    }

    @Test
    void unaLlaveQueNoEstaRegistradaNoEntra() throws Exception {
        crearLlave();
        llaves.clear(); // la borraron

        OpcionesResponseDTO opciones = service.opcionesParaEntrar();
        Map<String, Object> firma = celular.firmar(opciones.publicKey());

        assertThatThrownBy(() -> service.entrar(new LoginLlaveRequestDTO(opciones.solicitud(), firma), CLIENTE))
                .isInstanceOf(NoAutenticadoException.class);
    }

    // ---------- Ver y borrar ----------

    @Test
    void soloSePuedenBorrarLasPropias() throws Exception {
        crearLlave();
        UsuarioAutenticado otro = new UsuarioAutenticado(20L, "20520999", "ESTUDIANTE", "jti");

        assertThatThrownBy(() -> service.borrar(otro, 1L, CLIENTE)).isInstanceOf(RecursoNoEncontradoException.class);
        assertThat(service.listar(sesionAna)).hasSize(1);
    }
}
