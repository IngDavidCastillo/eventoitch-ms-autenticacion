package mx.edu.itch.autenticacion.config;

import java.time.Clock;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.stereotype.Component;

/**
 * Cuenta cuantas peticiones hace una IP en una ventana de tiempo (por ejemplo, 20 logins por minuto).
 * Complementa el bloqueo por cuenta: ese frena 5 contrasenas malas a UNA cuenta, este frena a quien prueba
 * una contrasena en MUCHAS cuentas, o a quien crea cuentas en masa con el registro publico.
 *
 * Vive en memoria: si el micro se reinicia, los contadores empiezan de cero (suficiente para este proyecto).
 */
@Component
public class LimitadorPorIp {

    /** Si hay mas claves que esto, se limpian las que ya no tienen peticiones recientes. */
    private static final int LIMPIAR_DESDE = 5_000;

    private final Map<String, Deque<Long>> peticiones = new ConcurrentHashMap<>();
    private final Clock reloj;

    public LimitadorPorIp() {
        this(Clock.systemUTC());
    }

    LimitadorPorIp(Clock reloj) {
        this.reloj = reloj;
    }

    /**
     * Registra una peticion de esa clave (por ejemplo "login|192.168.1.50").
     * @return 0 si se permite; si no, cuantos segundos faltan para que se libere un lugar
     */
    public long intentar(String clave, int maximo, long ventanaSegundos) {
        long ahora = reloj.millis();
        long ventanaMs = ventanaSegundos * 1000;
        Deque<Long> lista = peticiones.computeIfAbsent(clave, k -> new ArrayDeque<>());
        synchronized (lista) {
            while (!lista.isEmpty() && lista.peekFirst() <= ahora - ventanaMs) {
                lista.pollFirst();
            }
            if (lista.size() >= maximo) {
                long liberaEn = lista.peekFirst() + ventanaMs - ahora;
                return Math.max(1, (liberaEn + 999) / 1000);
            }
            lista.addLast(ahora);
        }
        if (peticiones.size() > LIMPIAR_DESDE) {
            limpiar(ahora, ventanaMs);
        }
        return 0;
    }

    private void limpiar(long ahora, long ventanaMs) {
        peticiones.entrySet().removeIf(e -> {
            synchronized (e.getValue()) {
                Long ultima = e.getValue().peekLast();
                return ultima == null || ultima <= ahora - ventanaMs;
            }
        });
    }
}
