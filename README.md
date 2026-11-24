| POST | `/api/v1/auth/password/temporal` | Público | 200 + AuthResponseDTO. Cuerpo `{ "username", "passwordActual", "passwordNueva" }`: cambia la contraseña temporal por una propia y entra |
| POST | `/api/v1/auth/admin/usuarios/{usuarioId}/password/enlace` | ADMINISTRADOR | 202: le manda a esa cuenta un enlace por correo para poner su contraseña; 503 si ms-notificaciones no respondió (entonces usar el PUT de arriba) |
| POST | `/api/v1/auth/password/restablecer` | Público (con el token del enlace) | 204, o 400 si el enlace no sirve, ya venció o la contraseña no cumple las reglas |
# ms-autenticacion

Microservicio de **EventoITCH** que guarda las credenciales (username y contraseña cifrada con BCrypt), emite el JWT al iniciar sesión y lo valida. El perfil de cada persona vive en `ms-usuarios`; aquí solo se guarda su `usuarioId`.

- Java 21 · Spring Boot · Spring Data JPA · MySQL 8 · Spring Security + JWT (HS256, 8 horas) · Lombok
- Puerto local: **8082**
- Base de datos: `db_autenticacion`
- Depende de: `ms-usuarios` (registro y estado en el login)

## Cómo correrlo en local

> **Llaves:** el micro no arranca si `JWT_SECRET` es débil (menos de 32 caracteres, muy repetitiva o un texto de ejemplo como el de arriba) o si `INTERNAL_API_KEY` tiene menos de 16 caracteres o es igual a `JWT_SECRET`. Genera una al azar en PowerShell con `[Convert]::ToBase64String((1..48 | % { Get-Random -Max 256 }))`.

1. Tener MySQL 8 corriendo. La base `db_autenticacion` se crea sola la primera vez (`createDatabaseIfNotExist=true`).
2. Crear `src/main/resources/application-local.properties` (no se sube a GitHub). `jwt.secret` e `internal.api-key` deben ser **iguales** a los de `ms-usuarios`:

   ```properties
   spring.datasource.url=jdbc:mysql://localhost:3306/db_autenticacion?createDatabaseIfNotExist=true&serverTimezone=America/Mexico_City
   spring.datasource.username=root
   spring.datasource.password=TU_PASSWORD
   jwt.secret=una-llave-de-al-menos-32-caracteres
   internal.api-key=una-llave-interna
   usuarios.url=http://localhost:8081
   ```

3. Arrancar primero `ms-usuarios` y luego este: clic derecho › **Run As › Spring Boot App**.
4. Probar: `GET http://localhost:8082/actuator/health` debe responder `{"status":"UP"}`.

## Variables de entorno (nube)

| Variable | Ejemplo | Descripción |
| --- | --- | --- |
| `PORT` | `8082` | Puerto (el proveedor lo asigna) |
| `DB_URL` | `jdbc:mysql://host:3306/db_autenticacion` | URL JDBC de la base |
| `DB_USERNAME` | `auth_app` | Usuario de la base |
| `DB_PASSWORD` | (secreto) | Contraseña de la base |
| `JWT_SECRET` | (secreto, 32+ caracteres) | La misma llave en todo el equipo |
| `INTERNAL_API_KEY` | (secreto) | La misma que en `ms-usuarios` |
| `USUARIOS_URL` | `https://ms-usuarios.up.railway.app` | URL pública de ms-usuarios |
| `ADMIN_PASSWORD` | (secreto) | Contraseña del administrador inicial. Sin ella no se crea |
| `ADMIN_RFC` | `ADMIN` | RFC del administrador inicial; también es su username |
| `ADMIN_EMAIL` | `admin@eventoitch.local` | Email del administrador inicial |
| `ADMIN_NOMBRE` / `ADMIN_APELLIDOS` | `Administrador` / `del Sistema` | Nombre del administrador inicial |
| `EUREKA_ENABLED` | `true` | Registrarse en Eureka (por defecto `false`) |
| `EUREKA_URL` | `https://eureka-eventoitch.onrender.com/eureka` | URL del servidor Eureka |
| `EUREKA_PREFER_IP` | `true` | Registrarse en Eureka con la IP (se elige sola la de Wi-Fi o Ethernet; se ignoran VirtualBox, Hyper-V, WSL, Bluetooth). En la nube `false` |
| `JWT_INACTIVIDAD_MINUTOS` | `15` | Minutos sin usar el token para cerrar la sesión (`0` lo desactiva) |
| `SEGURIDAD_INTENTOS_MAXIMOS` | `5` | Contraseñas incorrectas seguidas antes de bloquear la cuenta (`0` sin bloqueo) |
| `SEGURIDAD_BLOQUEO_MINUTOS` | `15` | Cuánto dura el bloqueo |
| `FRONT_URL` | `http://localhost:5173` | URL pública del front, para los enlaces de los correos de cuenta |
| `SEGURIDAD_ENLACE_MINUTOS` | `15` | Cuánto dura el enlace para restablecer la contraseña |
| `LIMITE_IP_LOGIN_POR_MINUTO` / `LIMITE_IP_REGISTRO_POR_HORA` | `60` / `60` | Máximo de logins por minuto y registros por hora desde la misma IP (429 `DEMASIADAS_PETICIONES`) |
| `CONFIAR_PROXY` | `false` | `true` solo si hay un Gateway o proxy delante: usa la IP de `X-Forwarded-For` |
| `ALERTAS_SEGURIDAD` | `true` | Mandar los correos de seguridad a `ms-notificaciones` (`false` los apaga) |

## Endpoints

| Método | Ruta | Quién puede | Respuesta |
| --- | --- | --- | --- |
| POST | `/api/v1/auth/registro` | Público (solo ESTUDIANTE o INVITADO) | 201 + token |
| POST | `/api/v1/auth/login` | Público | 200 + token; 401; 403 si está INACTIVO; **429** si la cuenta está bloqueada |
| POST | `/api/v1/auth/logout` | Autenticado | 204 |
| GET | `/api/v1/auth/validar` | Autenticado u otros servicios | 200 con `usuarioId`, `username`, `rol`, `ultimaActividad` e `inactivaEn`, o 401 |
| PUT | `/api/v1/auth/password` | Autenticado (su propia cuenta) | 204, o 400 si la actual no coincide |
| POST | `/api/v1/auth/admin/registro` | ADMINISTRADOR (cualquier rol) | 201 + token |
| PUT | `/api/v1/auth/admin/usuarios/{usuarioId}/password` | ADMINISTRADOR | 204, o 404 si esa cuenta no existe. Cuerpo `{ "passwordNueva": "..." }`. Cierra la sesión de esa cuenta, le quita el bloqueo y le manda un correo |
| GET | `/api/v1/auth/accesos?limite=20` | Autenticado (solo los suyos) | 200 + últimos accesos `{fecha, resultado, ip, navegador, dispositivo}` (máx. 50) |

### Reglas de negocio

- El `username` no se escribe: es el número de control (ESTUDIANTE), el RFC (DOCENTE, ORGANIZADOR, ADMINISTRADOR) o el email (INVITADO). En el login no importan mayúsculas o minúsculas.
- Contraseña de 8 a 72 caracteres, guardada con BCrypt. Nunca se devuelve. Toda contraseña nueva debe tener **al menos una letra y un número**, no ser de las más usadas (`12345678`, `password123`…), no contener el username y no ser un carácter repetido; al cambiarla debe ser distinta a la actual (400 si no cumple).
- En el login se consulta `ms-usuarios`: si el usuario está INACTIVO responde 403, y si un administrador le cambió el tipo de usuario, el rol se actualiza.
- `token_activo` guarda el `jti` del último token. El logout lo borra y `/validar` lo revisa.
- Si falla guardar la credencial después de crear el perfil, el perfil queda `INACTIVO` en `ms-usuarios` (compensación con borrado lógico).
- Si una cuenta `INACTIVA` se vuelve a registrar, se reactiva: mismo `usuarioId` y la misma credencial con la contraseña nueva.
- **Sesión por actividad:** si el token no se usa en `JWT_INACTIVIDAD_MINUTOS`, `/validar` cierra la sesión y responde 401. Solo vale una sesión a la vez: un login nuevo invalida el token anterior.
- **Bloqueo por intentos fallidos:** 5 contraseñas incorrectas seguidas bloquean la cuenta 15 minutos. Mientras dure, el login responde **429 CUENTA_BLOQUEADA** ("intenta de nuevo a las HH:mm") aunque la contraseña sea correcta. Un username que no existe responde el mismo 401 de siempre, para no revelar qué cuentas existen.
- **Límite por IP:** además del bloqueo por cuenta, una misma IP puede hacer como máximo 60 logins por minuto y 60 registros por hora; si se pasa, responde **429 DEMASIADAS_PETICIONES** con el header `Retry-After`. Frena a quien prueba una contraseña en muchas cuentas o crea cuentas en masa.
- **Historial de accesos:** cada intento de login (bueno o malo) se guarda en la tabla `accesos` con IP y navegador. Nunca se guarda la contraseña escrita.

### Contraseña temporal

Cuando un ADMINISTRADOR restablece la contraseña de otra cuenta, queda marcada como temporal (columna `debe_cambiar_password` de `credenciales`). Al iniciar sesión con ella, `POST /login` responde **202** `{ "requiereCambioPassword": true, "message": "..." }` sin token. La persona manda `POST /password/temporal` con su usuario, la temporal y la nueva (debe cumplir las reglas y ser distinta a la temporal); si todo está bien, recibe el token como en un login normal. Una temporal equivocada cuenta como intento fallido (mismo bloqueo que el login) y la ruta tiene el mismo límite por IP que el login. Cambiar la contraseña en Mi perfil también quita la marca.

### Correos de la cuenta

- **Cuenta creada por un administrador** (`POST /admin/registro`): si no se manda `password`, el sistema genera una temporal (12 caracteres) y le manda por correo su usuario y esa contraseña. La respuesta trae `credencialesEnviadas`; si es `false` (ms-notificaciones no respondió) trae también `passwordTemporal` para que el administrador se la dé en persona. Toda contraseña que pone un administrador queda como temporal y esta respuesta no trae token (no se abre sesión para la cuenta nueva).
- **Restablecer con enlace** (`POST /admin/usuarios/{id}/password/enlace`): manda `FRONT_URL/restablecer?token=...` (vence en `SEGURIDAD_ENLACE_MINUTOS` = 15 min, un solo uso; solo se guarda la huella SHA-256 del token en `restablecer_hash`). Con `POST /password/restablecer { token, passwordNueva }` la persona pone la suya: cierra la sesión abierta, quita el bloqueo y manda la alerta 2. La contraseña actual sigue sirviendo hasta que se use el enlace.
- Estos dos correos se mandan aunque `ALERTAS_SEGURIDAD=false` y se espera la respuesta de ms-notificaciones (tiempos límite 3 s/5 s).

### Alertas de seguridad por correo

Se mandan a `ms-notificaciones` (buscado en Eureka) con `POST /api/v1/notificaciones`. Van en segundo plano: si `ms-notificaciones` no responde, el login no falla, solo queda en el log.

| Alerta | Cuándo |
| --- | --- |
| Intentos fallidos | Al bloquearse la cuenta por 5 contraseñas incorrectas |
| Contraseña cambiada | Después de `PUT /password`, o cuando un administrador la restablece |
| Nuevo inicio de sesión | Login desde una IP y navegador que la cuenta nunca había usado (no en el primer login) |
| Sesión en otro lugar | Login nuevo cuando había otra sesión abierta y en uso desde otro lugar |
| Nuevo administrador | Se crea una cuenta ADMINISTRADOR; avisa a los demás administradores activos |

Las alertas de cambio de rol o de estado las manda `ms-usuarios`.

### Primer administrador

Como el `root` de MySQL, el primer administrador se crea solo. Al arrancar, `AdministradorInicial` pregunta a `ms-usuarios` si hay algún ADMINISTRADOR activo con credencial aquí:

- Si no hay ninguno, lo crea con las variables `ADMIN_*` (username `ADMIN` por defecto). En local la contraseña va en `application-local.properties` como `admin.inicial.password`.
- Si ya hay uno, no hace nada.
- Si `ms-usuarios` no está levantado o falta `ADMIN_PASSWORD`, solo lo avisa en el log y se reintenta en el siguiente arranque. Por eso conviene arrancar `ms-usuarios` primero.

`ms-usuarios` no deja desactivar ni quitarle el rol al último ADMINISTRADOR activo (409).

### Ejemplo: registro

```json
{
  "nombre": "Ana",
  "apellidos": "Torres Bello",
  "numeroControl": "20520123",
  "email": "ana.torres@chilpancingo.tecnm.mx",
  "telefono": "7471234567",
  "tipoUsuario": "ESTUDIANTE",
  "password": "MiClave2026"
}
```

Respuesta 201:

```json
{
  "token": "eyJhbGciOiJIUzI1NiJ9...",
  "tipo": "Bearer",
  "expiraEnSegundos": 28800,
  "usuarioId": 15,
  "rol": "ESTUDIANTE"
}
```

## Documentación (Swagger)

Con el servicio corriendo, abre **http://localhost:8082/swagger-ui.html**: ahí están todas las rutas, los DTOs y los códigos de respuesta. Para probar una ruta protegida, da clic en **Authorize** y pega el token de `POST /api/v1/auth/login` (sin la palabra `Bearer`). El JSON de la API está en `/v3/api-docs`. `SWAGGER_HABILITADO=false` lo apaga.

## Pruebas

- **Unitarias:** `mvnw test` (login, bloqueo y alertas, con Mockito).
- **Postman:** `postman/EventoITCH - ms-autenticacion.postman_collection.json`. Impórtala, escribe la contraseña del ADMIN en la variable `password` (columna *Current value*, nunca en el archivo) y corre la colección completa con **Run collection**. Prueba registro, login, validar, accesos, cambio de contraseña, bloqueo (429), registro por administrador y logout. Cada corrida crea cuentas de prueba con un sufijo al azar.

## Despliegue en la nube

JAR nativo en **Clever Cloud** (zona Montreal, instancia **XS**) con **MySQL de Clever Cloud** (add-on `db-autenticacion`, plan DEV gratis).

**Clever Cloud:** Create › Application › Java + Maven › repositorio `eventoitch-ms-autenticacion` (rama `main`). Cómo compila y arranca lo dice `clevercloud/maven.json` (`package -DskipTests` y el JAR de `target/`); sus variables de Maven no siempre se aplican, por eso va en ese archivo. Variable del proveedor: `CC_JAVA_VERSION=21`.

- **Tamaño XS (1 CPU, 1 GB), no nano:** en la nano (CPU compartida) el micro tardaba de 1 a 7 s en responder y el front mostraba "no responde"; en XS responde en 0.3 s. Se cobra por segundo (16 € por 30 días).
- **Pocas conexiones:** el MySQL DEV acepta solo 5 conexiones y en cada despliegue corren dos instancias al mismo tiempo. Por eso `SPRING_DATASOURCE_HIKARI_MAXIMUM_POOL_SIZE=2` y `SPRING_DATASOURCE_HIKARI_MINIMUM_IDLE=1`; con más, la instancia nueva no arranca (`max_user_connections`).
- **Koyeb y Azure no sirvieron (17-nov-2026):** Koyeb ya no tiene plan gratis para cuentas nuevas y Azure for Students tiene cuota 0 para App Service.

Variables propias:
- `INTERNAL_API_KEY` (la misma que ms-usuarios) y `USUARIOS_URL=https://` + la dirección de ms-usuarios.
- `ADMIN_PASSWORD` (más `ADMIN_RFC`, `ADMIN_EMAIL`, `ADMIN_NOMBRE`, `ADMIN_APELLIDOS`): con ellas se crea el primer administrador. La contraseña debe cumplir las reglas de contraseña (letras y números, sin la palabra admin ni el usuario).
- `FRONT_URL=https://` + el front en Vercel (para los enlaces de los correos).
- `CONFIAR_PROXY=true`: en la nube todas las peticiones llegan por el proxy del proveedor; sin esto el límite por IP contaría a todos como una sola IP.

Variables comunes (además de las de la tabla de arriba):

| Variable | Valor en la nube |
| --- | --- |
| `DB_URL` | `jdbc:mysql://HOST:3306/BASE?sslMode=PREFERRED&serverTimezone=America/Mexico_City` (host y base del add-on; cópialos con el botón, la `l` y el `1` se confunden) |
| `JWT_SECRET` | La misma llave de todo el equipo (nunca en el código) |
| `EUREKA_ENABLED` / `EUREKA_URL` | `true` / `https://eventoitch-eureka.onrender.com/eureka` |
| `EUREKA_PREFER_IP` / `EUREKA_HTTP` / `EUREKA_HTTPS` | `false` / `false` / `true` (se registra con su nombre público y https:443) |
| `EUREKA_HOSTNAME` | `app-da385a8b-7643-44a4-bbcd-17e19d0061f3.cleverapps.io` |
| `USUARIOS_URL` | `https://eventoitch-ms-usuarios-production.up.railway.app` |
| `FRONT_URL` | `https://eventoitch-front.vercel.app` |
| `CORS_ORIGENES` | `http://localhost:5173,https://eventoitch-front.vercel.app` |

`PORT` lo pone el proveedor solo. Las pruebas no se corren al construir en la nube (`-DskipTests`): necesitan la base y ya corren en GitHub Actions.

**Apagar y prender (para no gastar):** Overview › *STOP APP* (detenida no cobra la instancia). Para prender: *START* (tarda de 3 a 5 min). La base DEV es gratis y se queda encendida.

## URL pública

https://app-da385a8b-7643-44a4-bbcd-17e19d0061f3.cleverapps.io (salud: `/actuator/health`)
