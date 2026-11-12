# ms-autenticacion

Microservicio de **EventoITCH** que guarda las credenciales (username y contraseña cifrada con BCrypt), emite el JWT al iniciar sesión y lo valida. El perfil de cada persona vive en `ms-usuarios`; aquí solo se guarda su `usuarioId`.

- Java 21 · Spring Boot · Spring Data JPA · MySQL 8 · Spring Security + JWT (HS256, 8 horas) · Lombok
- Puerto local: **8082**
- Base de datos: `db_autenticacion`
- Depende de: `ms-usuarios` (registro y estado en el login)

## Cómo correrlo en local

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

## Endpoints

| Método | Ruta | Quién puede | Respuesta |
| --- | --- | --- | --- |
| POST | `/api/v1/auth/registro` | Público (solo ESTUDIANTE o INVITADO) | 201 + token |
| POST | `/api/v1/auth/login` | Público | 200 + token, 401 o 403 si está INACTIVO |
| POST | `/api/v1/auth/logout` | Autenticado | 204 |
| GET | `/api/v1/auth/validar` | Autenticado | 200 con `usuarioId`, `username` y `rol`, o 401 |
| PUT | `/api/v1/auth/password` | Autenticado (su propia cuenta) | 204, o 400 si la actual no coincide |
| POST | `/api/v1/auth/admin/registro` | ADMINISTRADOR (cualquier rol) | 201 + token |

### Reglas de negocio

- El `username` no se escribe: es el número de control (ESTUDIANTE), el RFC (DOCENTE, ORGANIZADOR, ADMINISTRADOR) o el email (INVITADO). En el login no importan mayúsculas o minúsculas.
- Contraseña de 8 a 72 caracteres, guardada con BCrypt. Nunca se devuelve.
- En el login se consulta `ms-usuarios`: si el usuario está INACTIVO responde 403, y si un administrador le cambió el tipo de usuario, el rol se actualiza.
- `token_activo` guarda el `jti` del último token. El logout lo borra y `/validar` lo revisa.
- Si falla guardar la credencial después de crear el perfil, el perfil queda `INACTIVO` en `ms-usuarios` (compensación con borrado lógico).
- Si una cuenta `INACTIVA` se vuelve a registrar, se reactiva: mismo `usuarioId` y la misma credencial con la contraseña nueva.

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

## URL pública

Pendiente.
