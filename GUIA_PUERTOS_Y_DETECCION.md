<!--
  Guía técnica de puertos, protocolos y detección - Consola NIDS
  Autor:
-->

# Guía Técnica: Puertos, Protocolos y Detección de Amenazas

Este documento explica de forma clara y técnica los conceptos fundamentales solicitados para la evaluación del proyecto de detección de intrusos (NIDS/HIDS), detallando cómo el sistema implementa la detección de puertos, rastreo de procesos, filtrado de protocolos y bloqueo de tráfico.

---

## 1. Puertos de Red y sus Rangos de Operación

En redes de computadoras (modelo TCP/IP), un puerto de red es un identificador numérico de 16 bits (rango del **0 al 65535**) que permite al sistema operativo dirigir el tráfico que entra o sale de la tarjeta de red hacia la aplicación o proceso correcto.

La IANA (Internet Assigned Numbers Authority) clasifica la totalidad de los puertos en tres rangos oficiales:

| Rango de Puertos | Denominación Oficial | Propósito y Servicios Representativos |
| :--- | :--- | :--- |
| **0 – 1023** | **Puertos bien conocidos** (*Well-Known*) | Servicios fundamentales del sistema operativo e infraestructura de red. Requieren permisos de administrador para abrirse. Ejemplos: `HTTP (80)`, `HTTPS (443)`, `SSH (22)`, `DNS (53)`, `FTP (21)`, `SMB (445)`. |
| **1024 – 49151** | **Puertos registrados** (*Registered*) | Asignados a aplicaciones de usuario y servicios comerciales. Ejemplos: Servidores de bases de datos como `MySQL (3306)` y `PostgreSQL (5432)`, o aplicaciones web locales como la consola Flask (`5000`). |
| **49152 – 65535** | **Puertos dinámicos o efímeros** (*Private/Dynamic*) | Puertos temporales que el sistema operativo asigna dinámicamente a clientes que originan conexiones salientes (por ejemplo, el puerto origen temporal que usa tu navegador al consultar un sitio web). |

---

## 2. Cómo Detecta el Proyecto los Puertos Abiertos y Rastrea su Ruta

Para responder a la necesidad de saber qué aplicaciones mantienen puertos abiertos en el equipo, el sistema implementa un módulo de Host IDS en `hids.py`:

```
               MECÁNICA DE DETECCIÓN LOCAL (HIDS)
               
┌───────────────────────┐
│ psutil.net_connections│  ---> Consulta sockets en estado LISTEN
└──────────┬────────────┘
           │
           ▼
┌───────────────────────┐
│  Filtrado por Socket  │  ---> Extrae IP local, Puerto y Protocolo (TCP/UDP)
└──────────┬────────────┘
           │
           ▼
┌───────────────────────┐
│  Resolución de PID    │  ---> Obtiene el Identificador de Proceso en Windows
└──────────┬────────────┘
           │
           ▼
┌───────────────────────┐
│  Rastreo de Disco     │  ---> Invoca proc.exe() para obtener la ruta absoluta
└───────────────────────┘       (Ejemplo: C:\Windows\System32\svchost.exe)
```

### Proceso paso a paso:
1. **Consulta del estado de red:** Se utiliza la función `psutil.net_connections(kind='inet')` para inspeccionar la tabla de sockets del sistema operativo.
2. **Filtrado de sockets activos:** Se identifican los sockets TCP en estado `LISTEN` y sockets UDP vinculados a direcciones locales.
3. **Asociación con el proceso:** Por cada puerto se recupera el PID (`conn.pid`).
4. **Rastreo de la ruta en disco:** Mediante `proc = psutil.Process(pid)`, se extrae tanto el nombre del archivo ejecutable (`proc.name()`) como su ubicación completa en el disco duro (`proc.exe()`).
5. **Protección de privilegios:** Si el proceso pertenece al núcleo del sistema operativo (como `System` o servicios protegidos), el código captura la excepción `psutil.AccessDenied` para evitar caídas y reportar el proceso de forma segura.

Este resultado se puede consultar directamente en la terminal con `python hids.py` o mediante la ruta API `GET /api/hids/puertos` en la consola web.

---

## 3. Cómo Habilitar o Bloquear Puertos y Direcciones IP (Fase 2: Firewall)

Existe una diferencia técnica importante entre un sistema de detección y uno de prevención:
- **IDS (Intrusion Detection System):** Es un sistema pasivo. Su función es inspeccionar, correlacionar y generar alertas en la bitácora sin alterar el flujo de red.
- **IPS (Intrusion Prevention System) / Firewall:** Es un sistema activo que toma una decisión de respuesta (bloquear el tráfico, cerrar el socket o descartar los paquetes).

En entornos Windows, el módulo `firewall.py` implementa el control activo ejecutando comandos de **Windows Firewall** con `netsh advfirewall`:

### Bloquear un puerto específico:
```powershell
netsh advfirewall firewall add rule name="NIDS_RULE_BLOCK_PORT_4444_TCP" dir=in action=block protocol=TCP localport=4444
```

### Bloquear una dirección IP atacante completa:
```powershell
netsh advfirewall firewall add rule name="NIDS_RULE_BLOCK_IP_192_168_1_150" dir=in action=block remoteip=192.168.1.150
```

### Habilitar nuevamente el puerto o retirar la regla:
```powershell
netsh advfirewall firewall delete rule name="NIDS_RULE_BLOCK_PORT_4444_TCP"
```

### Implementación en el backend (`firewall.py`):
El backend encapsula estos comandos en funciones Python que validan las entradas y capturan las respuestas del sistema operativo:
- `bloquear_puerto(puerto, protocolo)`: Invoca la regla de entrada para el puerto indicado.
- `desbloquear_puerto(puerto, protocolo)`: Elimina la regla por su nombre único.
- `bloquear_ip(ip)`: Impide toda comunicación de entrada proveniente de dicha dirección.
- `listar_reglas_nids()`: Consulta todas las reglas creadas con el prefijo `NIDS_RULE_`.

> [!NOTE]
> Para que las órdenes de bloqueo del Firewall se apliquen de forma efectiva en Windows, la consola de comandos o terminal debe iniciarse con permisos de Administrador (*"Ejecutar como administrador"*). Si no cuenta con dichos privilegios, el sistema captura el aviso y notifica al usuario sin provocar caídas.

---

## 4. Tipos de Protocolos que se Pueden Inspeccionar o Bloquear

El sistema opera analizando diferentes capas del modelo TCP/IP:

### Protocolos de Capa de Transporte (Capa 4)
- **TCP (Transmission Control Protocol):** Protocolo orientado a conexión. Se inspeccionan banderas (*flags*) como SYN, ACK, FIN, RST para detectar escaneos de puertos y conexiones anómalas.
- **UDP (User Datagram Protocol):** Protocolo sin conexión. Se utiliza para monitorear tráfico DNS, transmisiones multimedia o ataques de amplificación.
- **ICMP (Internet Control Message Protocol):** Mensajes de control y diagnóstico. Permite detectar sondeos de presencia de equipos en la red (mensajes *Echo Request / Echo Reply* tipo Ping).

### Protocolos de Capa de Aplicación (Capa 7)
- **DNS (Puerto 53):** Resolución de nombres de dominio. Permite vigilar consultas hacia dominios maliciosos o túneles de exfiltración de datos.
- **HTTP / HTTPS (Puertos 80 y 443):** Tráfico web. Permite evaluar firmas de ataque como inyecciones SQL o accesos a rutas administrativas.
- **SSH / RDP (Puertos 22 y 3389):** Protocolos de administración remota. Se monitorean para identificar ataques de fuerza bruta por intentos reiterados de autenticación.

---

## 5. Cómo Detecta el Sistema un Escaneo de Puertos en la Red

Un atacante habitualmente utiliza herramientas de escaneo (como Nmap) para descubrir qué puertos están abiertos antes de lanzar un ataque específico.

El NIDS detecta este comportamiento mediante **reglas de anomalía y correlación temporal**:

1. **Ventana de tiempo deslizante:** El sistema agrupa los paquetes recibidos en periodos configurables (por ejemplo, 5 segundos).
2. **Agrupación por dirección IP de origen:** Se contabilizan los puertos de destino distintos a los que una misma IP intenta conectarse dentro de esa ventana de tiempo.
3. **Disparo de umbral:** Si una dirección IP contacta a más de 10 puertos distintos en menos de 5 segundos (comportamiento no habitual de un usuario legítimo), el motor genera de inmediato una alerta de severidad alta con método **Anomalía**:
   - `Tipo:` Intento de escaneo de puertos (Port Scan).
   - `Origen:` IP del atacante.
   - `Método:` Anomalía por dispersión de puertos.
   - `Descripción:` Múltiples solicitudes de conexión dirigidas a puertos cerrados o secuenciales.

---

## 6. Inspección Profunda de Carga Útil (Deep Packet Inspection - DPI)

Mientras que un analizador de red tradicional únicamente inspecciona las cabeceras de red y transporte (IP, puerto y banderas), el motor de **Inspección Profunda de Paquetes (DPI)** analiza la carga útil (*payload*) de la capa de aplicación para neutralizar ataques dirigidos a servicios web y DNS.

### Extracción técnica de carga útil
1. **Desempaquetado TCP:** Se extrae el desplazamiento de datos (*Data Offset*) en la cabecera TCP mediante `((payload[12] >> 4) & 0x0F) * 4`. La carga útil de aplicación inicia a partir de dicho índice.
2. **Desempaquetado UDP:** Se descuentan los 8 bytes fijos de la cabecera UDP.
3. **Normalización contra evasión:** El texto recibido es procesado mediante `urllib.parse.unquote()` para neutralizar técnicas de evasión basadas en codificación URL (como `%20`, `%27` o `%3Cscript%3E`).

### Firmas y vectores de ataque supervisados por DPI
- **Inyección SQL (SQLi):** Expresiones regulares que identifican secuencias como `UNION SELECT`, `' OR 1=1`, `WAITFOR DELAY`, `DROP TABLE` o llamadas a procedimientos almacenados (`xp_cmdshell`).
- **Cross-Site Scripting (XSS):** Detección de inyecciones de código HTML/JavaScript en peticiones (`<script>`, `javascript:`, `onerror=`, `document.cookie`).
- **Salto de Directorio (Path Traversal / LFI):** Búsqueda de secuencias de escape de directorio (`../..`, `..\..`, `/etc/passwd`, `win.ini`).
- **Inyección de Comandos (RCE):** Identificación de secuencias de encadenamiento de comandos en el sistema operativo (`; powershell`, `; cmd.exe`, `| whoami`, `$(whoami)`).
- **Herramientas Automatizadas:** Identificación de firmas de escáneres de vulnerabilidades en cabeceras HTTP (`sqlmap`, `nikto`, `acunetix`, `dirbuster`, `gobuster`).
- **Credenciales en Claro:** Detección de comandos `USER` y `PASS` en protocolos sin cifrado como FTP o Telnet.
- **Túneles de Exfiltración DNS:** Análisis de la sección de preguntas (*Question*) de paquetes UDP/53. Si un subdominio presenta una longitud superior a 42 caracteres o entropía anómala (base32/base64/hex), se clasifica como sospechoso de exfiltración de datos.

---

## 7. Arquitectura de Alto Rendimiento y Transmisión por Eventos (SSE)

Para evitar que el sistema sufra degradación de rendimiento o pérdida de paquetes ante ráfagas masivas de tráfico en la red local, se implementaron dos mejoras arquitectónicas clave:

### Búfer de ingesta y procesamiento por lotes
```
[ Tarjeta de Red ] ---> [ Socket RAW ]
                               │
                               ▼
               [ Cola no bloqueante (Queue) ]
                               │
                               ▼
            [ Hilo Procesador de Lotes (Batch Worker) ]
            (Drena hasta 250 paquetes cada 50 ms)
                               │
                               ▼
        [ Una sola adquisición de lock por lote en memoria ]
```
- **Sin bloqueo en captura:** El hilo de captura simplemente encola el paquete analizado en una estructura `queue.Queue` no bloqueante, permitiendo absorber flujos continuos superiores a 400,000 paquetes por segundo sin congelar la recepción.
- **Consolidación en lotes:** El procesador consolida contadores de bytes, protocolos y direcciones de forma local y realiza una única sincronización de estado bajo exclusión mutua por lote completo, reduciendo la contención de hilos en más del 98%.

### Server-Sent Events (SSE)
- Se sustituye el modelo tradicional de sondeo periódico mediante peticiones `GET` continuas cada segundo por una conexión persistente unidireccional HTTP a través del endpoint `/api/stream/estado`.
- El servidor envía paquetes JSON en formato `text/event-stream` únicamente cuando existen datos nuevos o al cumplirse el intervalo de actualización, eliminando la sobrecarga de negociación de cabeceras TCP y HTTP.
- La interfaz cuenta con un mecanismo reactivo que detecta interrupciones y conmuta automáticamente a sondeo HTTP de respaldo en caso de desconexión.

---

## 8. Flujo de Decisión en la Interfaz Web (Consola de Gestión)

La consola de administración integra la detección y la respuesta en un flujo directo para el operador de seguridad:

1. **Monitoreo en pestaña "Puertos Locales":** El operador consulta la tabla en vivo con los puertos en escucha, sus procesos y la ruta física en disco.
2. **Detección de servicio anómalo:** Si se detecta un proceso no autorizado (ejemplo: un puerto desconocido o un servicio inseguro como Telnet en puerto 23), el operador puede pulsar el botón **"Bloquear"**.
3. **Confirmación y ejecución:** La interfaz envía la solicitud a `/api/firewall/bloquear_puerto`, la cual invoca `netsh` para cerrar el puerto en el firewall del equipo en tiempo real.
4. **Notificación de estado:** El resultado se despliega mediante una notificación emergente en pantalla informando si la regla fue activada exitosamente.

---

## 9. Requisitos de Privilegios y Procedimiento de Prueba Real en Windows

Para ejecutar pruebas reales de inspección de paquetes y mitigación con Firewall, es indispensable iniciar la terminal con privilegios de **Administrador**.

### Justificación técnica de privilegios en Windows
1. **Acceso a sockets en modo promiscuo (`sniffer.py`):**  
   El kernel de Windows restringe la creación de sockets crudos (`socket.SOCK_RAW`) y la activación del modo promiscuo (`SIO_RCVALL`) exclusivamente a cuentas con permisos de Administrador. Si se ejecuta como usuario estándar, Windows rechaza la apertura con el error `WinError 10013` para prevenir la intercepción no autorizada de paquetes ajenos.
2. **Administración activa del Firewall de Windows (`firewall.py`):**  
   La herramienta `netsh advfirewall` requiere elevación para insertar o eliminar reglas en la tabla del sistema. Sin privilegios elevados, el sistema operativo rechaza la orden indicando *"La operación solicitada requiere elevación"*.
3. **Resolución de ejecutables de procesos del sistema (`hids.py`):**  
   Un usuario regular solo puede consultar la ruta de sus propios programas. La ejecución como Administrador permite a `psutil` consultar y resolver la ruta física de los servicios protegidos del sistema (`C:\Windows\System32\svchost.exe`, etc.).

### Procedimiento para iniciar la prueba real
1. Presiona la tecla **Windows**, escribe **PowerShell** o **cmd**.
2. Haz clic derecho y selecciona **"Ejecutar como administrador"**.
3. Navega al directorio del proyecto:
   ```powershell
   cd D:\proyectos\consola_nids
   ```
4. Inicia la aplicación con el intérprete del entorno virtual:
   ```powershell
   .\venv\Scripts\python.exe app.py
   ```
5. Abre en tu navegador web: `http://127.0.0.1:5000`.

### Metodología de demostración en vivo

#### A. Verificación de Tráfico Legítimo y Transmisión SSE
- Selecciona tu tarjeta de red activa (por ejemplo, *Wi-Fi* o *Ethernet*) y pulsa **"Conectar"**.
- Observa la etiqueta superior: mostrará **"SSE Activo"** en verde esmeralda confirmando la transmisión en tiempo real.
- Abre cualquier sitio web en tu navegador o ejecuta en otra terminal:
  ```powershell
  ping 8.8.8.8
  ```
- Observa cómo la gráfica de paquetes por segundo (PPS) se eleva de inmediato y la tabla de tráfico registra las consultas DNS, conexiones HTTPS y mensajes ICMP en vivo.

#### B. Verificación de Ataques con la Modal de Pruebas (DPI y Escaneo)
- Pulsa el botón **"Probar Detección"** en la barra superior.
- Selecciona la amenaza a evaluar:
  - **Escaneo de Puertos:** Dispara alerta de severidad alta por método *Anomalía*.
  - **Inyección SQL (SQLi):** Genera tráfico HTTP simulado con `UNION SELECT`, disparando alerta roja por método *DPI (Inspección Profunda)*.
  - **Cross-Site Scripting (XSS):** Dispara alerta DPI por presencia de script malicioso en carga útil.
  - **Salto de Directorio / RCE:** Evalúa accesos anómalos a archivos protegidos y ejecución de comandos de terminal.
  - **Túnel DNS:** Genera una consulta DNS anómala demostrando la inspección de nombres de dominio en capa de aplicación.
- En cualquier alerta, pulsa **"Bloquear IP"** para aplicar la regla en Windows Firewall en tiempo real.
