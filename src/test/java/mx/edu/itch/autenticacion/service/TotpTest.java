package mx.edu.itch.autenticacion.service;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

import org.junit.jupiter.api.Test;

/**
 * TOTP con los ejemplos oficiales del RFC 6238 (apendice B, HMAC-SHA1, secreto "12345678901234567890").
 * El RFC da 8 digitos; los 6 que usan las apps son los ultimos 6.
 */
class TotpTest {

    static final byte[] SECRETO_RFC = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

    @Test
    void coincideConLosEjemplosDelRfc6238() {
        assertThat(Totp.codigo(SECRETO_RFC, Totp.paso(59), 8)).isEqualTo("94287082");
        assertThat(Totp.codigo(SECRETO_RFC, Totp.paso(1111111109L), 8)).isEqualTo("07081804");
        assertThat(Totp.codigo(SECRETO_RFC, Totp.paso(1111111111L), 8)).isEqualTo("14050471");
        assertThat(Totp.codigo(SECRETO_RFC, Totp.paso(1234567890L), 8)).isEqualTo("89005924");
        assertThat(Totp.codigo(SECRETO_RFC, Totp.paso(2000000000L), 8)).isEqualTo("69279037");
        assertThat(Totp.codigo(SECRETO_RFC, Totp.paso(20000000000L), 8)).isEqualTo("65353130");
    }

    @Test
    void lasAppsUsanLosUltimosSeisDigitos() {
        assertThat(Totp.codigo(SECRETO_RFC, Totp.paso(59))).isEqualTo("287082");
        assertThat(Totp.codigo(SECRETO_RFC, Totp.paso(1111111109L))).isEqualTo("081804"); // con cero a la izquierda
    }

    @Test
    void aceptaElPasoAnteriorYElSiguientePeroNoMasLejos() {
        long ahora = Totp.paso(1_800_000_000L);
        assertThat(Totp.verificar(SECRETO_RFC, Totp.codigo(SECRETO_RFC, ahora - 1), ahora, null)).isEqualTo(ahora - 1);
        assertThat(Totp.verificar(SECRETO_RFC, Totp.codigo(SECRETO_RFC, ahora + 1), ahora, null)).isEqualTo(ahora + 1);
        assertThat(Totp.verificar(SECRETO_RFC, Totp.codigo(SECRETO_RFC, ahora - 2), ahora, null)).isEqualTo(-1);
    }

    @Test
    void unCodigoYaUsadoNoSePuedeReusar() {
        long ahora = Totp.paso(1_800_000_000L);
        String codigo = Totp.codigo(SECRETO_RFC, ahora);

        assertThat(Totp.verificar(SECRETO_RFC, codigo, ahora, ahora)).isEqualTo(-1);
        assertThat(Totp.verificar(SECRETO_RFC, codigo, ahora, ahora - 1)).isEqualTo(ahora);
    }

    @Test
    void rechazaTextoQueNoSonSeisDigitos() {
        assertThat(Totp.verificar(SECRETO_RFC, "12345", 1, null)).isEqualTo(-1);
        assertThat(Totp.verificar(SECRETO_RFC, "abcdef", 1, null)).isEqualTo(-1);
        assertThat(Totp.verificar(SECRETO_RFC, null, 1, null)).isEqualTo(-1);
    }

    @Test
    void base32VaYRegresaIgual() {
        assertThat(Totp.base32("12345678901234567890".getBytes(StandardCharsets.US_ASCII)))
                .isEqualTo("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"); // el secreto del RFC en base32
        byte[] azar = Totp.nuevoSecreto(new SecureRandom());
        assertThat(Totp.desdeBase32(Totp.base32(azar))).isEqualTo(azar);
        assertThat(Totp.desdeBase32("gezd gnbv-gy3t")).isEqualTo(Totp.desdeBase32("GEZDGNBVGY3T"));
    }
}
