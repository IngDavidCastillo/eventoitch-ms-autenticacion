package mx.edu.itch.autenticacion.service;

/**
 * ms-notificaciones (Jashia) manda el campo "mensaje" como HTML. Aqui se arman los correos de la cuenta:
 * - escapar(): todo dato que viene de una persona (nombre, usuario) se escapa para que nadie pueda meter HTML
 *   o enlaces falsos en el correo con su nombre.
 * - Los acentos van como entidades HTML (&aacute;) para que se vean bien aunque cambie la codificacion.
 */
final class CorreoHtml {

    private CorreoHtml() {
    }

    static String escapar(String texto) {
        if (texto == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(texto.length());
        for (char c : texto.toCharArray()) {
            switch (c) {
                case '&' -> sb.append("&amp;");
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&#39;");
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    /** Enlace clicable; la URL la arma el sistema (FRONT_URL + token base64url), igual se escapa. */
    static String enlace(String url, String texto) {
        return "<a href=\"" + escapar(url) + "\">" + texto + "</a>";
    }
}
