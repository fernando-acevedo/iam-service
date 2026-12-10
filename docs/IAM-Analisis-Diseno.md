# IAM Service — Documento de Análisis y Diseño

> Microservicio de Identity & Access Management para portafolio freelance. Primer consumidor: Sistema de Inventario.
> Estado: diseño, sin código. Fecha: 2026-12-10.

---

## ✅ Decisiones confirmadas (2026-12-10)

| Tema | Decisión |
|---|---|
| Runtime | **.NET 10 LTS** (.NET 8 salió de soporte en nov-2026). Donde el documento menciona alternativas para .NET 8, aplica la de .NET 10 |
| Base de datos | **Azure SQL Database (free offer)**; local con contenedor SQL Server |
| Firma de tokens | **RS256 + JWKS** |
| Multi-aplicación | **Sí, en el MVP** (ClientApplication, permisos y audience por app) |
| MFA | **Post-MVP** |
| Refresh token | **En el body** de la respuesta de login/refresh (confirmado 2026-12-10). Cookie HttpOnly / BFF se puede agregar después si el inventario es un SPA. Auto-registro configurable por app (desactivado para `inventory`) |

---

## 1. Resumen ejecutivo

**Qué resuelve.** Centraliza la autenticación (quién sos) y la autorización (qué podés hacer) de varias aplicaciones. Las apps cliente no guardan contraseñas ni lógica de permisos: confían en un JWT firmado que emite el IAM y lo validan localmente.

**Por qué sirve para un portafolio.** Casi todo cliente freelance necesita login, roles y permisos, y casi todos los portafolios muestran solo un login con `[Authorize(Roles="Admin")]`. Este proyecto demuestra el nivel siguiente, y el sistema de inventario lo vuelve tangible, porque se ve un segundo servicio consumiéndolo de verdad.

**Qué demuestra técnicamente:**
- JWT firmado con clave **asimétrica (RS256)**, publicada en un endpoint **JWKS**, con rotación de claves por `kid`.
- **Refresh tokens opacos con rotación y detección de reutilización** (si se reusa un token, se revoca toda la familia).
- **RBAC + permisos granulares**: Usuario → Roles → Permisos (`inventory.items.write`), y el permiso es lo que se chequea en el código.
- **Autorización por políticas dinámicas** en ASP.NET Core (`IAuthorizationPolicyProvider` propio + `[HasPermission]`).
- **Multi-aplicación**: los permisos están agrupados por aplicación cliente y el token se emite para un `audience` concreto.
- Dogfooding: el propio IAM protege su API de administración con sus propios permisos (`iam.users.manage`).
- Clean Architecture, ProblemDetails (RFC 9457), versionado de la API, rate limiting, tests de integración con base de datos real, CI/CD a Azure.

---

## 2. Alcance funcional

### MVP
| Área | Capacidad |
|---|---|
| Autenticación | Registro (configurable por app), login, refresh, logout (sesión actual), logout-all (todas las sesiones), cambio de contraseña, `GET /me` |
| Usuarios | Alta por admin, listado paginado y filtrado, detalle, edición, desactivación (soft), bloqueo/desbloqueo, asignación de roles |
| Roles | CRUD, asignación de permisos (reemplazo del set completo), protección de roles de sistema |
| Permisos | Catálogo por aplicación: alta, listado, baja (si no está en uso) |
| Aplicaciones cliente | Registro de apps (`clientId`, audience, si permite auto-registro). CRUD mínimo |
| Infraestructura de tokens | `/.well-known/openid-configuration` (mínimo) y `/.well-known/jwks.json` |
| Operación | Health checks, logging estructurado, Swagger/OpenAPI, seed de datos demo |

### Nice to have (post-MVP, en orden de valor para el portafolio)
1. **Auditoría de accesos**: tabla `AuditEvent` (login ok/fallido, refresh-reuse detectado, cambios de roles y permisos) y endpoint de consulta.
2. **Paquete cliente `Iam.Client`**: librería que el inventario referencia (`AddIamAuthentication()`, `[HasPermission]`). Muestra pensamiento de plataforma.
3. **MFA TOTP** (Identity ya trae el soporte base: `AuthenticatorKey` y códigos de recuperación).
4. **Confirmación de email y reset de contraseña** (requiere un proveedor de email; en la demo, un sender de consola o un servicio gratuito).
5. **Revocación inmediata de access tokens** mediante denylist de `jti` (ver §6).
6. **Rotación automática de claves de firma**.
7. **Client Credentials** para comunicación entre servicios (machine-to-machine).

### Fuera del alcance (explícito)
- **No es un servidor OAuth2/OIDC completo**: no hay authorization code + PKCE, consentimiento ni pantallas de login hosteadas. *Trade-off:* para eso existen Duende IdentityServer (licencia comercial) u OpenIddict. Construir uno propio es mucho trabajo y está fuera del perfil "un solo desarrollador". Este servicio usa un flujo de credenciales directo vía API, adecuado para apps first-party.
- Login social (Google/Microsoft), SSO federado, SAML.
- Multi-tenancy (varias organizaciones aisladas).
- UI de administración (se administra por Swagger o `.http`; una UI puede ser un proyecto aparte).
- ABAC o permisos a nivel de registro ("solo puede editar SUS productos"). Eso es responsabilidad del servicio de negocio.

---

## 3. Modelo de dominio

### Entidades

| Entidad | Base | Campos clave |
|---|---|---|
| **User** | `IdentityUser<Guid>` | `Id`, `Email` (único, también es el username), `FirstName`, `LastName`, `IsActive`, `CreatedAt`, `LastLoginAt`, + los de Identity (`PasswordHash`, `SecurityStamp`, `LockoutEnd`, `AccessFailedCount`, `TwoFactorEnabled`) |
| **Role** | `IdentityRole<Guid>` | `Id`, `Name`, `Description`, `IsSystem` (no se puede borrar ni renombrar), `CreatedAt` |
| **UserRole** | `IdentityUserRole<Guid>` | `UserId`, `RoleId` (PK compuesta) |
| **ClientApplication** | propia | `Id`, `ClientId` (`inventory-api`, slug único), `Name`, `Audience`, `AllowSelfRegistration`, `DefaultRoleId?`, `IsActive` |
| **Permission** | propia | `Id`, `ApplicationId`, `Code` (`inventory.items.write`, único), `Description`, `Group` (para agrupar en UI) |
| **RolePermission** | propia | `RoleId`, `PermissionId` (PK compuesta) |
| **RefreshToken** | propia | `Id`, `UserId`, `ApplicationId`, `TokenHash` (SHA-256, índice único), `FamilyId`, `CreatedAt`, `ExpiresAt`, `AbsoluteExpiresAt`, `RevokedAt?`, `RevokedReason?`, `ReplacedByTokenId?`, `CreatedByIp`, `UserAgent` |
| **AuditEvent** *(post-MVP)* | propia | `Id`, `Timestamp`, `UserId?`, `EventType`, `Ip`, `Details` (JSON) |

No se usan `IdentityUserClaim`, `IdentityRoleClaim`, `IdentityUserLogin` ni `IdentityUserToken` en el MVP (las tablas existen por Identity, pero quedan vacías). *Decisión:* `RolePermission` como tabla propia en vez de `RoleClaims`, por integridad referencial (FK a un catálogo real) y para poder consultar "qué roles tienen este permiso".

### Relaciones
```
User 1 ──< UserRole >── 1 Role 1 ──< RolePermission >── 1 Permission >── 1 ClientApplication
User 1 ──< RefreshToken >── 1 ClientApplication
```
- User N:M Role (vía UserRole)
- Role N:M Permission (vía RolePermission)
- ClientApplication 1:N Permission
- User 1:N RefreshToken (una fila por sesión y dispositivo; varias filas comparten `FamilyId` a lo largo de las rotaciones)

**Roles globales, permisos por aplicación.** Un rol como "Encargado de depósito" puede reunir permisos de varias apps. Al hacer login para una app, el token lleva **solo** los permisos de esa app.

### Por qué permisos granulares y no solo roles
- **El código chequea capacidades, no cargos.** `[HasPermission("inventory.items.write")]` no cambia cuando el negocio inventa el rol "Supervisor de turno". Con `[Authorize(Roles="Admin,Manager")]` hay que redeployar cada vez que cambia el organigrama.
- **Los roles se vuelven configuración.** El cliente crea y ajusta sus roles en runtime sin tocar código.
- **Principio de menor privilegio** auditable: se puede responder exactamente quién puede borrar productos.
- **Trade-off:** más tablas, más complejidad de administración y un token más grande. Se mitiga con un catálogo acotado (decenas de permisos, no cientos) y una convención de nombres estricta: `{app}.{recurso}.{acción}`.

### Seed inicial
- App `iam` con permisos `iam.users.read`, `iam.users.manage`, `iam.roles.manage`, `iam.permissions.manage`, `iam.applications.manage`, `iam.audit.read`.
- App `inventory` con `inventory.items.read/write/delete`, `inventory.stock.adjust`, `inventory.reports.read`.
- Roles: `SuperAdmin` (sistema, todos los `iam.*`), `InventoryManager`, `InventoryViewer`.
- Usuario admin cuya contraseña sale de configuración, nunca hardcodeada.

---

## 4. Diseño de la API

Base: `/api/v1`. JSON. Errores en formato **ProblemDetails** (`application/problem+json`) con `traceId`; los errores de validación incluyen un diccionario `errors`.

### Auth (`/api/v1/auth`)
| Método | Ruta | Auth | Request | Response OK |
|---|---|---|---|---|
| POST | `/auth/register` | Anónimo | `{ email, password, firstName, lastName, clientId }` | `201` `{ userId }` (si la app permite auto-registro) |
| POST | `/auth/login` | Anónimo | `{ email, password, clientId }` | `200` `{ accessToken, accessTokenExpiresAt, refreshToken, refreshTokenExpiresAt, tokenType:"Bearer" }` |
| POST | `/auth/refresh` | Anónimo | `{ refreshToken, clientId }` | `200` mismo shape que login (refresh token **nuevo**) |
| POST | `/auth/logout` | Anónimo* | `{ refreshToken }` | `204` (idempotente) |
| POST | `/auth/logout-all` | Bearer | — | `204` (revoca todos los refresh tokens del usuario y rota el SecurityStamp) |
| GET | `/auth/me` | Bearer | — | `200` `{ id, email, name, roles[], permissions[] }` |
| POST | `/auth/change-password` | Bearer | `{ currentPassword, newPassword }` | `204` (revoca las demás sesiones) |

\* Logout solo necesita el refresh token: el access token puede estar vencido.

### Usuarios (`/api/v1/users`)
| Método | Ruta | Permiso | Request / Query | Response OK |
|---|---|---|---|---|
| GET | `/users` | `iam.users.read` | `?page&pageSize&search&isActive&roleId` | `200` `{ items[], page, pageSize, totalCount }` |
| GET | `/users/{id}` | `iam.users.read` | — | `200` UserDetail (con roles) |
| POST | `/users` | `iam.users.manage` | `{ email, firstName, lastName, password?, roleIds[] }` | `201` + `Location` |
| PUT | `/users/{id}` | `iam.users.manage` | `{ firstName, lastName, isActive }` | `200` |
| DELETE | `/users/{id}` | `iam.users.manage` | — | `204` (soft: `IsActive=false` + revoca sesiones) |
| PUT | `/users/{id}/roles` | `iam.users.manage` | `{ roleIds[] }` (reemplaza el set completo) | `204` |
| POST | `/users/{id}/lock` | `iam.users.manage` | `{ until? }` | `204` |
| POST | `/users/{id}/unlock` | `iam.users.manage` | — | `204` |
| GET | `/users/{id}/sessions` | `iam.users.read` | — | `200` sesiones activas *(opcional MVP)* |

### Roles (`/api/v1/roles`)
| Método | Ruta | Permiso | Request | Response OK |
|---|---|---|---|---|
| GET | `/roles` | `iam.roles.manage` | — | `200` lista con conteo de usuarios |
| GET | `/roles/{id}` | `iam.roles.manage` | — | `200` con permisos |
| POST | `/roles` | `iam.roles.manage` | `{ name, description }` | `201` |
| PUT | `/roles/{id}` | `iam.roles.manage` | `{ name, description }` | `200` (`409` si `IsSystem`) |
| DELETE | `/roles/{id}` | `iam.roles.manage` | — | `204` (`409` si es de sistema o tiene usuarios) |
| PUT | `/roles/{id}/permissions` | `iam.roles.manage` | `{ permissionIds[] }` | `204` |

### Permisos y aplicaciones
| Método | Ruta | Permiso | Request | Response OK |
|---|---|---|---|---|
| GET | `/permissions` | `iam.permissions.manage` | `?applicationId` | `200` |
| POST | `/permissions` | `iam.permissions.manage` | `{ applicationId, code, description, group }` | `201` |
| DELETE | `/permissions/{id}` | `iam.permissions.manage` | — | `204` / `409` si está asignado |
| GET | `/applications` | `iam.applications.manage` | — | `200` |
| POST | `/applications` | `iam.applications.manage` | `{ clientId, name, audience, allowSelfRegistration, defaultRoleId? }` | `201` |
| PUT | `/applications/{id}` | `iam.applications.manage` | ídem | `200` |

### Infraestructura (sin versión)
| Método | Ruta | Descripción |
|---|---|---|
| GET | `/.well-known/openid-configuration` | Discovery mínimo: `issuer`, `jwks_uri`. Permite que los clientes configuren solo `Authority` |
| GET | `/.well-known/jwks.json` | Claves públicas activas (actual + anterior durante la rotación) |
| GET | `/health/live`, `/health/ready` | Liveness / readiness (este último incluye la base de datos) |

### Códigos de estado
| Código | Cuándo |
|---|---|
| 200 / 201 / 204 | OK / creado (con `Location`) / OK sin cuerpo |
| 400 | Validación (ProblemDetails con `errors`) |
| 401 | Sin token, token inválido o vencido; **credenciales inválidas en login** (mensaje genérico); refresh token inválido, revocado o reusado |
| 403 | Autenticado pero sin el permiso |
| 404 | Recurso inexistente |
| 409 | Conflicto: email duplicado, rol de sistema, permiso en uso |
| 423 | *(evitar)* Para una cuenta bloqueada se usa **401 genérico** para no revelar el estado de la cuenta. *Trade-off:* peor UX contra no filtrar información. Para la demo recomiendo el 401 genérico |
| 429 | Rate limit excedido (con `Retry-After`) |
| 500 | Error no controlado (ProblemDetails sin stack trace en producción) |

### Versionado
- **Segmento de URL** (`/api/v1/...`) con `Asp.Versioning.Http/Mvc`. *Trade-off:* menos "puro" que versionar por header o media type, pero es explícito, cacheable, fácil de probar con curl y Swagger lo muestra por versión. Es la opción más legible para quien revisa el portafolio.
- Política: los cambios no-breaking van en la misma versión; un breaking change crea `v2` y `v1` queda deprecado (header `api-deprecated-versions`).
- Los claims del JWT también son un contrato: se documentan y no se cambian sin versionar.

---

## 5. Arquitectura técnica

### Estructura de la solución (Clean Architecture, pragmática)
```
Iam.sln
├─ src/
│  ├─ Iam.Domain           Entidades propias (Permission, RolePermission, RefreshToken, ClientApplication), reglas, constantes de permisos. Sin dependencias.
│  ├─ Iam.Application      Casos de uso (AuthService, UserService, RoleService...), DTOs, validadores, interfaces (ITokenService, ISigningKeyProvider, IClock, IIamDbContext).
│  ├─ Iam.Infrastructure   EF Core DbContext (IdentityDbContext), configuraciones, migraciones, TokenService (JWT RS256), proveedor de claves, seed.
│  ├─ Iam.Api              Endpoints, auth/authz, filtros, rate limiting, ProblemDetails, OpenAPI, health checks, Program.cs.
│  └─ Iam.Client           (post-MVP) Librería para consumidores: AddIamAuthentication(), HasPermissionAttribute, policy provider.
└─ tests/
   ├─ Iam.UnitTests        Domain + Application (servicios con fakes).
   └─ Iam.IntegrationTests WebApplicationFactory + Testcontainers (base de datos real).
```

**Decisiones y trade-offs:**
- **User y Role heredan de los tipos de Identity**, así que Domain depende de `Microsoft.Extensions.Identity.Stores`. Es una impureza deliberada: separar un modelo de dominio puro y mapearlo contra Identity duplica todo sin beneficio real a esta escala. Conviene documentarlo en el README como decisión consciente, porque eso suma puntos.
- **Sin MediatR**: servicios de aplicación simples. MediatR pasó a licencia comercial en 2025 y agrega indirección innecesaria aquí. *Trade-off:* sin pipeline behaviors. La validación y el logging se resuelven con filtros de endpoint.
- **Controllers vs Minimal APIs**: recomiendo **Controllers**, porque son más familiares para clientes empresariales, el versionado y la documentación son más maduros y es más fácil de leer en el portafolio. Minimal APIs agrupadas también es válido.
- **Sin repositorios genéricos sobre EF Core**: Application usa `IIamDbContext` (DbSets) más `UserManager`/`RoleManager`. Menos capas sin valor.

### Integración ASP.NET Core Identity + capa de permisos
- Se usa **`AddIdentityCore<User>()`** (no `AddIdentity`, que configura cookies) + `AddRoles<Role>()` + `AddEntityFrameworkStores<IamDbContext>()`.
- **No se usa `MapIdentityApi`** (.NET 8+): emite bearer tokens propietarios (no JWT estándar), no tiene permisos ni multi-audiencia, y otros servicios no pueden validarlos sin llamar al IAM. Conviene explicarlo en el README.
- Identity aporta: hashing de contraseñas, políticas de contraseña, lockout, `SecurityStamp`, unicidad de email y la base para MFA.
- La capa propia aporta: `ClientApplication`, `Permission`, `RolePermission`, `RefreshToken`, emisión de JWT y resolución de permisos efectivos.

**Resolución de permisos en el login:**
`UserRoles → RolePermissions → Permissions WHERE ApplicationId = app del clientId`, y se agregan al JWT como claims `perm` repetidos.

### Patrón de autorización basada en permisos
**Elegido: policy-based authorization con permisos como claims en el JWT + policy provider dinámico.**

1. `[HasPermission("inventory.items.write")]` hereda de `AuthorizeAttribute` y genera una política con nombre `perm:inventory.items.write`.
2. `PermissionPolicyProvider : IAuthorizationPolicyProvider` crea la política al vuelo para cualquier nombre con prefijo `perm:` (sin registrar políticas una por una) y delega el resto al provider por defecto.
3. `PermissionRequirement` + `PermissionAuthorizationHandler` verifica que exista un claim `perm` con ese valor.
4. Constantes en `Iam.Domain/Permissions.cs` para evitar strings mágicos.

**Trade-off clave: permisos en el token vs consulta a la base de datos o al IAM en cada request**
| | Permisos en el JWT (elegido) | Consulta a BD/IAM por request |
|---|---|---|
| Latencia | Cero, validación local | Llamada de red o consulta a BD |
| Acoplamiento | El inventario funciona aunque el IAM esté caído (hasta que vence el token) | El IAM se vuelve un punto único de falla |
| Frescura | Un cambio de permisos tarda hasta el TTL del access token (15 min) | Inmediata |
| Tamaño del token | Crece con los permisos (aceptable con menos de ~60) | Mínimo |

La staleness se mitiga con un TTL corto (15 min). Al cambiar los roles de un usuario se revocan sus refresh tokens, así que en el próximo refresh obtiene sus permisos nuevos.

### Estrategia de tokens entre microservicios
**Recomendado: RS256 (asimétrico) + JWKS.**
| | HS256 (simétrico) | RS256 (asimétrico) ✅ |
|---|---|---|
| Secreto compartido | Cada consumidor tiene la clave y **podría emitir tokens** | Los consumidores solo tienen la clave pública |
| Distribución | Copiar el secreto a cada servicio | Los clientes la descubren solos (`Authority` + JWKS) |
| Rotación | Coordinada en todos los servicios | Se publica una nueva `kid` y los clientes la toman solos |
| Complejidad | Mínima | Moderada (gestión de la clave privada) |
| Valor en el portafolio | Bajo | Alto: es lo que hacen Auth0, Entra ID y Keycloak |

**Claims del access token:** `iss`, `aud` (audience de la app), `sub` (userId), `jti`, `iat`, `nbf`, `exp`, `email`, `name`, `role` (múltiple, informativo), `perm` (múltiple, el que se chequea). Header: `alg=RS256`, `kid`.

**Gestión de claves:** RSA 2048 (o ECDSA P-256 / ES256 si se quiere un token más chico). La clave privada vive en Key Vault (o en un app setting como fallback) y la carga `ISigningKeyProvider`. El JWKS publica la clave actual y la anterior. En el MVP la rotación es manual: se agrega la clave nueva, se publican ambas, se firma con la nueva y se retira la vieja pasado el TTL máximo.

---

## 6. Estrategia de seguridad

### Contraseñas
- `PasswordHasher<TUser>` de Identity: **PBKDF2-HMAC-SHA512, 100.000 iteraciones, salt de 128 bits** (formato V3, por defecto desde .NET 7). Rehash automático si cambian los parámetros.
- Política: mínimo 10 caracteres, sin exigir mezclas arbitrarias (en línea con NIST 800-63B). *Opcional:* chequeo contra contraseñas filtradas (HIBP k-anonymity) como nice-to-have.
- Nunca se loguean contraseñas ni tokens: hay que configurar el destructuring de Serilog para excluirlos.

### Ciclo de vida del refresh token
- **Formato:** opaco, 256 bits aleatorios (`RandomNumberGenerator`), codificado en Base64Url. **En la BD se guarda solo su SHA-256**: si se filtra la base, los tokens no sirven.
- **TTL:** access token de 15 min. Refresh token con 14 días de inactividad (sliding) y un **máximo absoluto** de 30 días (`AbsoluteExpiresAt` se hereda en la familia).
- **Rotación:** cada `/refresh` marca el token actual como `RevokedAt=now, Reason=Rotated, ReplacedByTokenId=nuevo` y emite uno nuevo con el mismo `FamilyId`.
- **Detección de reutilización:** si llega un token ya rotado, se asume robo → **se revoca toda la familia** (`Reason=ReuseDetected`), se registra un evento de auditoría y se responde 401. El atacante y la víctima quedan deslogueados, y la víctima vuelve a loguearse.
- **Concurrencia:** dos pestañas que refrescan a la vez disparan falsos positivos de reuso. *Trade-off:* agregar una ventana de gracia de unos segundos (aceptar el token rotado si el reemplazo es reciente y el contexto es el mismo) contra un servicio más estricto. Recomiendo una gracia de 10–30 s, documentada.
- La rotación se hace en una **transacción** con chequeo de concurrencia (rowversion o un `UPDATE ... WHERE RevokedAt IS NULL` que verifique las filas afectadas).
- **Limpieza:** un `BackgroundService` o un job borra los tokens vencidos hace más de N días. *Ojo:* en F1 la app se duerme, así que la limpieza se ejecuta oportunísticamente al arrancar o en el login.

### Revocación
| Mecanismo | Qué revoca | MVP |
|---|---|---|
| Revocar el refresh token (logout) | Una sesión, efectivo al vencer el access token | ✅ |
| Revocar todos los refresh tokens del usuario (logout-all, cambio de contraseña, desactivación, cambio de roles) | Todas las sesiones | ✅ |
| Rotar el `SecurityStamp` | Invalida operaciones de Identity ligadas al stamp | ✅ |
| Denylist de `jti` del access token (caché distribuida) | Access token inmediato | ❌ post-MVP |

**Trade-off explícito:** con JWT validado localmente, **un access token robado vale hasta 15 minutos**. Es el precio de no consultar al IAM en cada request. La denylist lo resuelve, pero obliga a los consumidores a consultarla (Redis compartido o un endpoint de introspección), lo que reintroduce el acoplamiento. Para el MVP alcanza con TTL corto + revocación de refresh tokens, y eso se documenta.

**Notas de revocación:**
- Revocar una sesión desde admin (`DELETE /users/{id}/sessions/{familyId}`) **no corta el access token vigente en clientes externos** (valen hasta 15 min). En la API del IAM el corte es inmediato solo si se rota el `SecurityStamp` (logout-all, cambio de contraseña, desactivar, cambio de roles): el claim `sst` del access token se compara con el stamp actual y la API rechaza con 401 `session_revoked` los tokens sin `sst` o con un `sst` distinto.
- El claim `sst` es el SHA-256 del `SecurityStamp` truncado a 96 bits (Base64Url), sin clave. Es aceptable porque el stamp es aleatorio de alta entropía (no adivinable por diccionario), el hash no permite derivarlo, y su valor solo cambia al revocar sesiones.

### Protección contra ataques comunes
| Ataque | Mitigación |
|---|---|
| Fuerza bruta / credential stuffing | Lockout de Identity (5 intentos → 15 min) + **rate limiting** nativo (`Microsoft.AspNetCore.RateLimiting`) por IP en `/auth/*` (p. ej. 10/min) |
| Enumeración de usuarios | Mensaje y código genéricos en login y registro; tiempo de respuesta similar (se hashea igual aunque el usuario no exista). **Excepción aceptada:** (1) `register` mantiene el `409 email_already_registered` (el auto-registro está desactivado por defecto en las apps de negocio); (2) en login queda un residual de enumeración por tiempo (el `UPDATE` del contador de fallos solo ocurre si el usuario existe). Mitigación: rate limit en `/auth/*` + lockout de Identity |
| Replay del refresh token | Rotación + detección de reutilización |
| Replay del access token | TTL corto, validación de `exp`/`nbf`, `ClockSkew` reducido (30 s) |
| Tokens forjados | RS256, `ValidAlgorithms = [RS256]` (bloquea `alg=none` y la confusión HS/RS), validación de `iss`/`aud`/firma |
| Token de otra app | Validación estricta de `aud`: un token de `inventory` no sirve en otra app |
| Escalada de privilegios | Los endpoints de admin requieren permisos `iam.*`; no se puede quitar el último SuperAdmin; los roles de sistema son inmutables |
| Inyección SQL | EF Core parametrizado, sin SQL crudo concatenado |
| Transporte | HTTPS obligatorio + HSTS; CORS con lista explícita de orígenes |
| Fuga de información | ProblemDetails sin stack traces en producción; secretos fuera del repo |
| Mass assignment | DTOs de entrada específicos; nunca se bindean entidades |

---

## 7. Stack tecnológico

| Capa | Elección | Nota |
|---|---|---|
| Runtime | **.NET 10 LTS** (recomendado) / .NET 8 | Ver aviso inicial |
| Identidad | ASP.NET Core Identity (`AddIdentityCore`) | |
| ORM | EF Core 10 (u 8) | Migraciones code-first |
| Base de datos | **Azure SQL Database (free offer)**, ver abajo | |
| JWT emisión | `Microsoft.IdentityModel.JsonWebTokens` (`JsonWebTokenHandler`) | Más rápido y moderno que `System.IdentityModel.Tokens.Jwt` |
| JWT validación | `Microsoft.AspNetCore.Authentication.JwtBearer` | También en el inventario |
| Validación | FluentValidation (licencia Apache 2.0) | Endpoint filter / action filter |
| Logging | Serilog (+ sink a consola; opcional Application Insights) | Correlation id / traceId |
| API docs | .NET 10: `Microsoft.AspNetCore.OpenApi` + **Scalar** o Swagger UI. .NET 8: Swashbuckle | Esquema de seguridad Bearer documentado |
| Versionado | `Asp.Versioning.Mvc` + `.ApiExplorer` | |
| Rate limiting | `Microsoft.AspNetCore.RateLimiting` (nativo) | |
| Health | `AspNetCore.HealthChecks.SqlServer` / nativo | |
| Tests | xUnit, **Testcontainers** (SQL Server o PostgreSQL real), `WebApplicationFactory`, NSubstitute, **Shouldly** | FluentAssertions v8 pasó a licencia comercial, así que conviene evitarlo |
| CI/CD | GitHub Actions | build + test + deploy |
| Local | Docker Compose (base de datos) + `.http` files / Bruno | |

### SQL Server vs PostgreSQL para este caso
| Criterio | Azure SQL (SQL Server) | PostgreSQL |
|---|---|---|
| Costo en Azure a largo plazo | **Free offer permanente**: serverless, 100k vCore-s/mes, 32 GB, auto-pausa | Flexible Server gratis solo 12 meses (cuentas nuevas); después se paga. Alternativa: Neon/Supabase gratis, fuera de Azure |
| Integración .NET/EF Core | Primera clase | Muy buena (Npgsql) |
| Mercado freelance .NET | Mayoría de clientes corporativos/pyme Microsoft | Startups, clientes cost-conscious |
| Desarrollo local | Contenedor de ~1.5 GB, pesado en RAM | Liviano |
| Cold start | Auto-pausa → primera query lenta (~segundos) tras inactividad | Depende del proveedor (Neon también suspende) |

**Recomendación: Azure SQL free offer.** Queda todo en Azure, no tiene vencimiento a los 12 meses y es lo que esperan los clientes .NET típicos. *Trade-off:* el cold start de F1 más el de la base serverless se suman, así que la primera request después de horas de inactividad puede tardar entre 10 y 30 s. Hay que documentarlo en el README ("demo en free tier"). El diseño no usa nada específico del motor, así que cambiar de proveedor es trivial.

---

## 8. Estrategia de despliegue

### Azure App Service F1: realidad del free tier
- 60 min de CPU por día, 1 GB de RAM, **sin Always On** (se duerme tras ~20 min sin tráfico), sin deployment slots, sin SSL en dominio propio (sí HTTPS en `*.azurewebsites.net`). Alcanza para una demo de portafolio; no sirve para producción, y el README debe decirlo explícitamente.
- Plan Linux, runtime .NET 10 (u 8). Deploy desde GitHub Actions con `azure/webapps-deploy` usando OIDC (federated credentials). Si no, publish profile.

### Configuración y secretos
| Dato | Dónde |
|---|---|
| Connection string | App Service → *Connection strings* (o una Key Vault reference) |
| Clave privada de firma (PEM/JWK) | **Key Vault**, referenciado desde app settings con `@Microsoft.KeyVault(...)` usando la **managed identity** del App Service. Key Vault Standard cobra por operación: centavos al mes en una demo |
| Fallback más simple | App setting con la clave en Base64. *Trade-off:* menos seguro y menos vistoso, pero sin dependencias. Conviene verificar en la implementación que la managed identity y las KV references funcionen en F1 |
| Contraseña del admin seed, orígenes CORS, issuer | App settings |
| Local | `dotnet user-secrets` + `appsettings.Development.json` (sin secretos) |

### Migraciones
- **Recomendado para la demo:** aplicarlas al arrancar, detrás de un flag (`Database:MigrateOnStartup=true`), y lo mismo con el seed. *Trade-off:* simple, pero mala práctica en entornos con varias instancias. Se documenta y se deja como alternativa un `efbundle` en el pipeline (requiere abrir el firewall de Azure SQL al runner).

### Cómo lo consume un cliente
- URL base: `https://<iam-app>.azurewebsites.net`
- Flujo:
  1. `POST /api/v1/auth/login { email, password, clientId:"inventory" }` devuelve el access token y el refresh token.
  2. El cliente llama a la API del inventario con `Authorization: Bearer <accessToken>`.
  3. La API del inventario valida el JWT localmente. Las claves las obtiene **una vez** de `/.well-known/jwks.json` y las cachea.
  4. Cuando vence (401), el cliente hace `POST /auth/refresh`, guarda el refresh token **nuevo** y reintenta.

---

## 9. Roadmap de desarrollo

| Fase | Contenido | Esfuerzo est. |
|---|---|---|
| **0. Fundaciones** | Solución, proyectos, Docker Compose de la base, Serilog, ProblemDetails, versionado, OpenAPI, health checks, CI (build + test) | 5–7 h |
| **1. Auth básico + JWT** | Entidades User/Role/ClientApplication, Identity, migración inicial, registro, login, emisión RS256, JWKS + discovery, `/me`, lockout | 10–14 h |
| **2. Roles y permisos** | Permission, RolePermission, seed, resolución de permisos por app, `HasPermission` + policy provider, CRUD de usuarios, roles, permisos y aplicaciones, paginación | 14–18 h |
| **3. Refresh y revocación** | RefreshToken, rotación, detección de reutilización, ventana de gracia, logout/logout-all, revocación al cambiar contraseña o roles, rate limiting, limpieza | 10–14 h |
| **4. Calidad** | Tests unitarios + de integración con Testcontainers (flujos completos: login → refresh → reuse → 401; 403 por permiso faltante) | 8–12 h (en parte, en paralelo a cada fase) |
| **5. Deploy** | Azure SQL, App Service F1, Key Vault + managed identity, GitHub Actions con OIDC, smoke test post-deploy | 6–10 h |
| **6. Portafolio** | README, diagramas, colección `.http`, ADRs, GIF o video corto de demo | 5–8 h |
| **Total MVP** | | **~58–83 h** (unas 3–4 semanas a media jornada) |

Después: auditoría (6–8 h), `Iam.Client` (6–8 h), MFA TOTP (8–12 h).

---

## 10. Criterios de "listo para portafolio"

### Checklist funcional
- [ ] Login, refresh con rotación, reuse detection y logout funcionando en la URL pública
- [ ] Un usuario sin el permiso recibe 403; con el permiso, 200 (demostrable en Swagger)
- [ ] Cambiar los permisos de un rol se refleja tras el refresh
- [ ] JWKS público y un token decodificable en jwt.io que muestre `kid`, `aud` y `perm`
- [ ] Seed demo con usuarios de distintos roles (credenciales demo en el README, con permisos limitados)
- [ ] Rate limiting y lockout verificables

### Checklist de calidad
- [ ] CI en verde con badge; tests de integración contra una base real
- [ ] Cero secretos en el repo (también en el historial)
- [ ] OpenAPI con descripciones, ejemplos y esquema Bearer
- [ ] Errores consistentes en ProblemDetails
- [ ] Warnings tratados como errores; `nullable` habilitado

### README debe incluir
1. Qué es y el link a la demo en vivo (+ aviso de cold start del free tier)
2. **Diagrama de arquitectura** (Mermaid): cliente → IAM → JWT → API de inventario, y el JWKS
3. **Diagrama de secuencia** de login, refresh con rotación y detección de reuso
4. Diagrama ER del modelo
5. Ejemplos con **curl**: login, llamada autenticada, refresh, 403
6. **Decisiones de diseño (ADRs cortos)**: RS256 vs HS256, permisos en el token vs lookup, refresh opaco hasheado, por qué no `MapIdentityApi`, por qué no un servidor OIDC completo, Identity en Domain, Azure SQL
7. Limitaciones conocidas y lo que haría en producción (denylist, Always On, rotación automática de claves, OIDC completo)
8. Cómo correrlo localmente en menos de 5 minutos (`docker compose up` + `dotnet run`)
9. Cómo se integra un cliente (link al repo del inventario)

---

## 11. Conexión con el Sistema de Inventario

### Flujo
```
[UI Inventario] --login(clientId=inventory)--> [IAM] --JWT(aud=inventory-api, perm=[inventory.*])-->
[UI] --Bearer--> [API Inventario] --valida firma con JWKS cacheado, aud, exp--> [HasPermission("inventory.items.write")]
```
- El inventario **no tiene tabla de usuarios propia** para autenticación. Como mucho guarda el `sub` (userId) en campos de auditoría (`CreatedBy`).
- **No llama al IAM por request**: solo descarga el JWKS al inicio y cuando aparece un `kid` desconocido.

### Lo que debe hacer la API del inventario
1. `AddAuthentication(JwtBearer)` con `Authority = <url IAM>` (con eso descubre JWKS e issuer), `Audience = "inventory-api"`, `ValidAlgorithms = [RS256]`, `ClockSkew` de 30 s, y `MapInboundClaims = false` para conservar `sub` y `perm` tal cual.
2. Registrar `PermissionPolicyProvider` + `PermissionAuthorizationHandler` (copiados o vía el paquete `Iam.Client`).
3. Decorar los endpoints: `[HasPermission(InventoryPermissions.ItemsWrite)]`.
4. Una política fallback que exija usuario autenticado en todo endpoint por defecto.
5. Los permisos del inventario se registran en el IAM (seed o `POST /permissions`). La convención de nombres es el contrato entre ambos.

### Lo que debe hacer la UI del inventario
- **Si es un SPA:** access token en memoria. *Trade-off* para el refresh token: guardarlo en localStorage es simple pero vulnerable a XSS; el patrón **BFF** (el backend del inventario guarda los tokens y el navegador solo tiene una cookie HttpOnly) es más seguro y más complejo. Para el portafolio recomiendo BFF o, como mínimo, documentar el riesgo.
- **Si es server-rendered (MVC/Blazor Server):** los tokens se guardan del lado del servidor, en la sesión o la cookie de autenticación, y el problema desaparece.
- La UI puede usar los claims `perm` del token (o `/auth/me`) para ocultar botones, pero **la autorización real siempre ocurre en la API**.

---

## Preguntas clave — estado

1. ~~¿.NET 10 o .NET 8?~~ → **.NET 10**
2. ~~¿Azure SQL o PostgreSQL?~~ → **Azure SQL**
3. ~~¿RS256 o HS256?~~ → **RS256 + JWKS**
4. ~~¿Multi-aplicación en el MVP?~~ → **Sí**
5. ~~¿MFA en el MVP?~~ → **Después**
6. **Pendiente:** ¿cómo va a ser la UI del inventario (SPA React/Angular, Blazor, MVC)? ¿Registro público o solo alta por admin? No bloquea las fases 0–2; hay que definirlo antes de la fase 3 (refresh tokens).

---

## Próximo paso sugerido
Con las respuestas, convertir las fases 0–1 en tareas concretas para Claude Code, empezando por el scaffold de la solución en un repo nuevo (p. ej. `C:\src\iam-service`) con commits por fase.
