package mx.edu.itch.autenticacion.config;

import jakarta.servlet.http.HttpServletRequest;
import mx.edu.itch.autenticacion.entity.Acceso;

/**
 * Desde donde llega una peticion: IP y navegador (header User-Agent).
 * Lo arma el controller y lo usa el service para la tabla accesos y las alertas de seguridad.
 */
public record DatosCliente(String ip, String navegador) {

    /**
     * Si la peticion paso por un proxy o por el Gateway, la IP real del usuario viene en el primer valor
     * de X-Forwarded-For; si no, se usa la IP de la conexion.
     */
    public static DatosCliente de(HttpServletRequest request) {
        String ip = request.getHeader("X-Forwarded-For");
        if (ip != null && !ip.isBlank()) {
            ip = ip.split(",")[0].trim();
        } else {
            ip = request.getRemoteAddr();
        }
        return new DatosCliente(recortar(ip, 45), recortar(request.getHeader("User-Agent"), Acceso.NAVEGADOR_MAX));
    }

    private static String recortar(String texto, int maximo) {
        if (texto == null || texto.isBlank()) {
            return null;
        }
        return texto.length() > maximo ? texto.substring(0, maximo) : texto;
    }
}
