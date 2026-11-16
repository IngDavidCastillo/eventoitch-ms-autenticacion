package mx.edu.itch.autenticacion.config;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

/** Limite de peticiones por IP en login y registro (contrato, seccion 8). */
class LimiteIpFilterTest {

    private MockHttpServletResponse llamar(LimiteIpFilter filtro, String metodo, String ruta, String ip, String xff)
            throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest(metodo, ruta);
        req.setRemoteAddr(ip);
        if (xff != null) {
            req.addHeader("X-Forwarded-For", xff);
        }
        MockHttpServletResponse res = new MockHttpServletResponse();
        filtro.doFilter(req, res, new MockFilterChain());
        return res;
    }

    private LimiteIpFilter filtro(boolean confiarProxy) {
        return new LimiteIpFilter(new LimitadorPorIp(), true, confiarProxy, 3, 2);
    }

    @Test
    void despuesDelMaximoRespondeLimiteConRetryAfter() throws Exception {
        LimiteIpFilter f = filtro(false);
        for (int i = 0; i < 3; i++) {
            assertThat(llamar(f, "POST", "/api/v1/auth/login", "10.0.0.1", null).getStatus()).isEqualTo(200);
        }
        MockHttpServletResponse cuarto = llamar(f, "POST", "/api/v1/auth/login", "10.0.0.1", null);

        assertThat(cuarto.getStatus()).isEqualTo(429);
        assertThat(cuarto.getHeader("Retry-After")).isNotNull();
        assertThat(cuarto.getContentAsString()).contains("DEMASIADAS_PETICIONES").contains("Demasiados intentos");
    }

    @Test
    void otraIpNoSeVeAfectada() throws Exception {
        LimiteIpFilter f = filtro(false);
        for (int i = 0; i < 4; i++) {
            llamar(f, "POST", "/api/v1/auth/login", "10.0.0.1", null);
        }
        assertThat(llamar(f, "POST", "/api/v1/auth/login", "10.0.0.2", null).getStatus()).isEqualTo(200);
    }

    @Test
    void loginYRegistroSeCuentanPorSeparado() throws Exception {
        LimiteIpFilter f = filtro(false);
        for (int i = 0; i < 4; i++) {
            llamar(f, "POST", "/api/v1/auth/login", "10.0.0.1", null);
        }
        assertThat(llamar(f, "POST", "/api/v1/auth/registro", "10.0.0.1", null).getStatus()).isEqualTo(200);
        assertThat(llamar(f, "POST", "/api/v1/auth/registro", "10.0.0.1", null).getStatus()).isEqualTo(200);
        assertThat(llamar(f, "POST", "/api/v1/auth/registro", "10.0.0.1", null).getStatus()).isEqualTo(429);
    }

    @Test
    void otrasRutasNoTienenLimite() throws Exception {
        LimiteIpFilter f = filtro(false);
        for (int i = 0; i < 10; i++) {
            assertThat(llamar(f, "GET", "/api/v1/auth/validar", "10.0.0.1", null).getStatus()).isEqualTo(200);
        }
    }

    @Test
    void sinConfiarEnElProxyInventarseXForwardedForNoSirve() throws Exception {
        LimiteIpFilter f = filtro(false);
        for (int i = 0; i < 3; i++) {
            llamar(f, "POST", "/api/v1/auth/login", "10.0.0.1", "1.1.1." + i);
        }
        // Aunque cambie el header, sigue contando la IP real de la conexion
        assertThat(llamar(f, "POST", "/api/v1/auth/login", "10.0.0.1", "9.9.9.9").getStatus()).isEqualTo(429);
    }

    @Test
    void confiandoEnElProxySeUsaLaIpDelUsuario() throws Exception {
        LimiteIpFilter f = filtro(true);
        for (int i = 0; i < 4; i++) {
            llamar(f, "POST", "/api/v1/auth/login", "10.0.0.99", "200.1.1.1");
        }
        // Mismo proxy, otro usuario: no se bloquea
        assertThat(llamar(f, "POST", "/api/v1/auth/login", "10.0.0.99", "200.2.2.2").getStatus()).isEqualTo(200);
    }
}
