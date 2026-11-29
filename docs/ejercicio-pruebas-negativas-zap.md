# Ejercicio: pruebas negativas + escaneo pasivo con ZAP

## Parte 1 — Pruebas negativas

**Endpoint:** `POST /WebGoat/service/admin/users/{username}/reset-password`
(código del contenedor, no de una lección: aquí no se toca ninguna vulnerabilidad intencional).

**Archivo:** `src/test/java/org/owasp/webgoat/container/users/AdminResetPasswordNegativeTest.java`
Corren contra la cadena de filtros real de Spring Security y la base de datos en memoria.

```bash
./mvnw -Dtest=AdminResetPasswordNegativeTest test
```

| # | Prueba | Control que verifica | Esperado | Al quitar el control |
|---|--------|----------------------|----------|----------------------|
| 1 | `anonymousRequest_isRejectedWith401` | **Autenticación**: `/service/admin/**` exige sesión (`WebSecurityConfig`) | 401 y contraseña sin cambios | Endpoint en `permitAll` y sin `@PreAuthorize` → `expected:<401> but was:<200>` |
| 2 | `regularUser_isForbidden` | **Autorización**: `hasAuthority("WEBGOAT_ADMIN")` en el filtro + `@PreAuthorize` | 403 para `WEBGOAT_USER`, contraseña sin cambios | Se cambia a "solo autenticado" → `expected:<403> but was:<200>` |
| 3 | `maliciousUsername_isRejectedWith400` | **Validación de entrada**: `@Pattern(USERNAME_PATTERN)` en el `@PathVariable` | 400 con `admin' OR '1'='1` y con 101 caracteres | Se quita `@Pattern` → `expected:<400> but was:<404>` |
| 4 | `unknownUser_returns404WithoutLeakingDetails` | **Manejo de errores**: el `try/catch` convierte el fallo en un 404 limpio | 404 sin `UsernameNotFoundException`, ni el mensaje, ni la traza | Se quita el `try/catch` → `expected:<404> but was:<302>` (la excepción se propaga) |

Nota: el control de validación (3) no existía y se agregó en `AdminController`. El patrón
`^[A-Za-z0-9._@-]{1,100}$` admite usuarios registrados y nombres OAuth (correos, ids).

Las cuatro mutaciones se aplicaron una a una, de forma temporal, y cada una rompió su prueba.
Con la mutación 1 también falla la prueba 2, lo cual es esperable porque el endpoint queda
público.

## Parte 2 — ZAP (escaneo pasivo)

### Preparación

1. Instalar ZAP. El cask de Homebrew está deshabilitado porque no pasa Gatekeeper, así que:
   descargar el instalador macOS (Apple Silicon o Intel) desde
   https://www.zaproxy.org/download/, arrastrar `ZAP.app` a `/Applications` y quitar la
   cuarentena con `xattr -dr com.apple.quarantine /Applications/ZAP.app`. También sirve
   *System Settings → Privacy & Security → Open Anyway*. Trae Java incluido.
2. Arrancar WebGoat: `./mvnw spring-boot:run` → `http://127.0.0.1:8080/WebGoat`.
   Si el 8080 está ocupado: `WEBGOAT_PORT=18080 WEBWOLF_PORT=19090 ./mvnw spring-boot:run`.
3. En ZAP, cambiar el puerto del proxy: *Settings/Options → Network → Local Servers/Proxies*,
   poner **8090** en `localhost`. Si al arrancar ZAP avisa que el 8080 está en uso, poner
   8090 en ese diálogo.
4. Abrir Chrome con un perfil aparte que use el proxy (sin tocar el proxy del sistema):
   ```bash
   open -na "Google Chrome" --args --user-data-dir="$HOME/.zap-chrome" \
     --proxy-server="http://127.0.0.1:8090" --proxy-bypass-list="<-loopback>"
   ```
   `<-loopback>` hace que el tráfico a `127.0.0.1` también pase por ZAP.
   Alternativa: en ZAP, *Manual Explore* abre un navegador ya configurado.
5. Navegar WebGoat: login, registro, varias lecciones (SQL Injection, XSS, etc.).
6. Revisar la pestaña **Alerts**. Para el informe: *Report → Generate Report* (HTML).

### Resultado del escaneo

Informe: `2026-11-28-ZAP-Report-.html` (ZAP 2.17.0, escaneo pasivo sobre
`http://127.0.0.1:18080/WebGoat`). 15 tipos de alerta en total: 1 de riesgo alto, 6 medio,
2 bajo y 6 informativas.

| Alerta | Riesgo | Instancias |
|---|---|---|
| Vulnerable JS Library | Alto (underscore) / Medio (jQuery) | 1 / 5 |
| Absence of Anti-CSRF Tokens | Medio | 5 |
| Content Security Policy (CSP) Header Not Set | Medio | 5 |
| Missing Anti-clickjacking Header | Medio | 5 |
| Cross-Domain Misconfiguration | Medio | 1 |
| Sub Resource Integrity Attribute Missing | Medio | 1 |
| Cookie without SameSite Attribute | Bajo | 2 |
| X-Content-Type-Options Header Missing | Bajo | 6 |
| Otras 6 informativas (comentarios sospechosos, info en URL, etc.) | Informativo | — |

### Tres alertas analizadas

Se eligió una alerta por nivel de riesgo (alto, medio y bajo). La causa de la 2 y la 3 está en
`WebSecurityConfig.java`, que desactiva las cabeceras de seguridad
(`.headers(headers -> headers.disable())`) y la protección CSRF (`.csrf(csrf -> csrf.disable())`).
En WebGoat esto es **intencional**, porque las lecciones de clickjacking y CSRF lo necesitan.
Las correcciones describen qué se haría en una aplicación real.

#### 1. Vulnerable JS Library (underscore.js 1.10.2) — Riesgo: **Alto**

- **Evidencia:** `GET /WebGoat/js/libs/underscore-min.js` → `HTTP/1.1 200`; el archivo
  empieza con `// Underscore.js 1.10.2`. ZAP lo asocia a **CVE-2021-23358**
  (CWE-1395, OWASP 2021 A06 – Componentes vulnerables y desactualizados).
- **Impacto:** `_.template` en versiones anteriores a 1.12.1 permite inyección de código
  si se le pasan datos no confiables en el parámetro `variable`. Que la librería se cargue en
  cada página amplía la superficie de ataque.
- **Corrección:** actualizar a underscore 1.13.x o superior. Mejor aún, gestionar las
  librerías de frontend con un gestor de paquetes (WebJars/npm) en vez de archivos copiados
  a mano, y agregar un análisis de dependencias en CI (OWASP Dependency-Check, `npm audit`)
  que falle cuando aparezca un CVE alto.
- **Nota:** ZAP también reporta jQuery 2.1.4 (riesgo medio, CVE-2020-11022/11023,
  CVE-2019-11358, CVE-2015-9251). En WebGoat esa copia es **deliberada**: `main.js` la carga
  como `jqueryvuln` para las lecciones, así que no se debe actualizar. underscore, en cambio,
  es una librería base del shell.

#### 2. Content Security Policy (CSP) Header Not Set — Riesgo: **Medio**

- **Evidencia:** `GET /WebGoat/login` → `HTTP/1.1 200`. La respuesta solo trae
  `Content-Type`, `Content-Language`, `Date` y `content-length`; no hay
  `Content-Security-Policy`. Aparece en 5 URLs. ZAP la marca como *SYSTEMIC*, es decir,
  afecta a toda la aplicación (CWE-693, OWASP 2021 A05).
- **Impacto:** si hay una inyección (XSS), el navegador no tiene ninguna política que
  limite los scripts que se ejecutan ni a dónde se envían los datos.
- **Corrección:**
  ```java
  .headers(h -> h.contentSecurityPolicy(csp -> csp.policyDirectives(
      "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'")))
  ```
  Empezar en modo `Content-Security-Policy-Report-Only`, sacar el JS inline a archivos y
  luego pasarla a modo bloqueante. `frame-ancestors 'none'` también resuelve la alerta
  "Missing Anti-clickjacking Header".

#### 3. Cookie without SameSite Attribute — Riesgo: **Bajo**

- **Evidencia:** `GET /WebGoat/` → `HTTP/1.1 302` con
  `Set-Cookie: JSESSIONID=012F10377C0863D72F5304EA4A0F970F; Path=/WebGoat; HttpOnly`.
  Tiene `HttpOnly`, pero le faltan `SameSite` y `Secure`.
- **Impacto:** el navegador envía la cookie de sesión en peticiones iniciadas por otros
  sitios. Junto con la ausencia de tokens CSRF (otra alerta del mismo informe), un sitio
  malicioso puede hacer acciones en nombre del usuario.
- **Corrección:** en `application.properties`:
  ```properties
  server.servlet.session.cookie.same-site=strict
  server.servlet.session.cookie.secure=true   # cuando se sirva por HTTPS
  ```
  Además, reactivar la protección CSRF de Spring Security.

## Entregables

- [x] Enlace al commit:
      https://github.com/CarlosPavajeau/WebGoat/commit/b2c50af2b8ff3e0934cc180b3cdec7d8c6cd3abe
- [x] Nota de controles: tabla de la Parte 1
- [x] Informe HTML de ZAP (`~/Downloads/2026-11-28-ZAP-Report-.html`) + notas de las tres alertas
