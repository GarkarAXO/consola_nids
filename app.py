"""
Servidor web y API backend - Consola de gestión NIDS
Autor:

Este archivo coordina el funcionamiento de la consola de gestión para el sistema
de detección de intrusos. Se encarga de recibir los datos de tráfico y las alertas
que genera el motor de seguridad, mantener las estadísticas actualizadas en tiempo
real y proveer los servicios necesarios para que el usuario pueda supervisar la
red, consultar la bitácora y ajustar parámetros desde el navegador. Incorpora
control de autenticación administrativa, validación estricta de parámetros y
registro de auditoría para operaciones de mitigación.
"""

import collections
import csv
import functools
import io
import json
import os
import queue
import secrets
import threading
import time
from datetime import datetime

import psutil
from flask import Flask, Response, jsonify, render_template, request, session

import db
import firewall
import hids
import sniffer

app = Flask(__name__)
app.json.sort_keys = False

# Carga de variables de entorno mediante python-dotenv con respaldo nativo
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    for _archivo_env in (".env", "env"):
        if os.path.exists(_archivo_env):
            try:
                with open(_archivo_env, "r", encoding="utf-8") as _f_env:
                    for _linea in _f_env:
                        _linea = _linea.strip()
                        if _linea and not _linea.startswith("#") and "=" in _linea:
                            _k, _v = _linea.split("=", 1)
                            _k = _k.strip()
                            _v = _v.strip().strip('"').strip("'")
                            if _k not in os.environ:
                                os.environ[_k] = _v
            except Exception:
                pass

# Clave secreta para gestión de sesiones seguras (generada aleatoriamente si no se define en .env)
app.secret_key = os.environ.get("NIDS_SECRET_KEY") or secrets.token_hex(32)

# Credenciales administrativas y token de API leídos estrictamente desde el entorno o archivo .env
ADMIN_USUARIO = os.environ.get("NIDS_ADMIN_USER")
ADMIN_PASSWORD = os.environ.get("NIDS_ADMIN_PASSWORD")
ADMIN_API_KEY = os.environ.get("NIDS_API_KEY")

# Inicialización de la base de datos local SQLite
db.inicializar_bd()

lock = threading.Lock()

# Estado operativo y métricas en memoria
estado = {
    "conectado": False,
    "interfaz": None,
    "inicio": None,
    "paquetes": 0,
    "bytes": 0,
}
paquetes_recientes = collections.deque(maxlen=100)
alertas = collections.deque(maxlen=5000)
protocolos = collections.Counter()
origenes = collections.Counter()
serie_pps = collections.deque([0] * 60, maxlen=60)
_contador_segundo = 0

# Seguimiento de intentos fallidos de inicio de sesión para detección de fuerza bruta
intentos_fallidos_login = collections.defaultdict(lambda: collections.deque(maxlen=20))
ultimo_aviso_login_fuerza = {}

# Carga inicial de alertas históricas desde la base de datos local
for _a in reversed(db.consultar_alertas(limite=500)):
    alertas.appendleft(_a)

# Parámetros editables para el motor de detección persistidos en config.json
CONFIG_PREDETERMINADA = {
    "ventana_seg": 10,
    "umbral_conexiones": 8,
    "ventana_ping_sweep_seg": 10,
    "umbral_ping_sweep": 10,
    "ventana_fuerza_bruta_seg": 60,
    "umbral_fuerza_bruta": 10,
    "umbral_mismo_puerto": 15,
    "umbral_dns": 15,
    "umbral_pps": 300,
    "enfriamiento_seg": 20,
    "lista_blanca": "192.168.1.1",
    "notificar_severidad_minima": "baja",
    "inspeccion_dpi": 1,
    "inspeccionar_web": 1,
    "inspeccionar_dns": 1,
}
configuracion = db.cargar_configuracion(CONFIG_PREDETERMINADA)


def hora():
    """Retorna la hora actual del sistema en formato HH:MM:SS."""
    return datetime.now().strftime("%H:%M:%S")


def sanitizar_campo_csv(valor):
    """
    Evita la inyección de fórmulas en hojas de cálculo (CSV Injection)
    anteponiendo un apóstrofe a textos que inicien con caracteres ejecutables.
    """
    texto = str(valor if valor is not None else "")
    if texto and texto[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + texto
    return texto


def requiere_autenticacion(f):
    """
    Restringe el acceso a endpoints administrativos verificando la existencia
    de una sesión activa en cookies o la cabecera X-API-Key / Bearer Token.
    """
    @functools.wraps(f)
    def decorada(*args, **kwargs):
        if session.get("usuario"):
            return f(*args, **kwargs)

        api_key = request.headers.get("X-API-Key")
        auth_header = request.headers.get("Authorization", "")
        token_bearer = auth_header.split(" ", 1)[1] if auth_header.startswith("Bearer ") else ""

        if ADMIN_API_KEY and ((api_key and api_key == ADMIN_API_KEY) or (token_bearer and token_bearer == ADMIN_API_KEY)):
            return f(*args, **kwargs)

        return jsonify({
            "ok": False,
            "mensaje": "Acceso restringido. Se requiere autenticación como administrador.",
            "codigo": "NO_AUTORIZADO",
        }), 401
    return decorada


def obtener_actor_actual():
    """
    Identifica el nombre del usuario y la dirección IP que originó la petición.
    """
    usuario = session.get("usuario") or "Token-API"
    ip_origen = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()
    return usuario, ip_origen


# Cola no bloqueante para absorción y consolidación de paquetes de red
_cola_ingesta_paquetes = queue.Queue(maxsize=30000)


def registrar_paquete(p):
    """
    Inserta el paquete de forma no bloqueante en la cola de procesamiento por lotes,
    evitando la saturación y contención de bloqueos durante ráfagas de tráfico intenso.
    """
    try:
        _cola_ingesta_paquetes.put_nowait(p)
    except queue.Full:
        pass


def _procesador_lotes_trafico():
    """
    Hilo consumidor que consolida paquetes acumulados en lotes periódicos,
    reduciendo drásticamente la frecuencia de bloqueos exclusivos en memoria.
    """
    global _contador_segundo
    while True:
        lote = []
        try:
            primer_paquete = _cola_ingesta_paquetes.get(timeout=0.05)
            lote.append(primer_paquete)
            while len(lote) < 250:
                try:
                    lote.append(_cola_ingesta_paquetes.get_nowait())
                except queue.Empty:
                    break
        except queue.Empty:
            continue

        if not lote:
            continue

        total_nuevos_paquetes = len(lote)
        total_nuevos_bytes = 0
        conteo_protos = collections.Counter()
        conteo_origenes = collections.Counter()
        paquetes_formateados = []

        hora_actual = hora()
        for p in lote:
            total_nuevos_bytes += int(p.get("len", 0) or 0)
            conteo_protos[p.get("proto", "OTRO")] += 1
            src = p.get("src")
            if src:
                conteo_origenes[src] += 1
            paquetes_formateados.append({
                "hora": p.get("hora", hora_actual),
                "src": p.get("src", ""),
                "dst": p.get("dst", ""),
                "proto": p.get("proto", ""),
                "puerto": p.get("puerto", ""),
                "len": p.get("len", ""),
                "info": p.get("info", ""),
            })

        with lock:
            estado["paquetes"] += total_nuevos_paquetes
            estado["bytes"] += total_nuevos_bytes
            _contador_segundo += total_nuevos_paquetes
            protocolos.update(conteo_protos)
            origenes.update(conteo_origenes)
            for pf in reversed(paquetes_formateados[-40:]):
                paquetes_recientes.appendleft(pf)


threading.Thread(target=_procesador_lotes_trafico, daemon=True).start()


NIVEL_SEVERIDAD = {"baja": 1, "media": 2, "alta": 3}


def registrar_alerta(a):
    """
    Registra un evento de seguridad detectado por el motor en la bitácora
    con su nivel de severidad, método de detección y detalles de origen,
    persistiendo la evidencia en la base de datos local SQLite.
    Descarta eventos que no alcancen el umbral de severidad mínima configurado.
    """
    severidad = str(a.get("severidad", "baja")).strip().lower()
    min_sev = str(configuracion.get("notificar_severidad_minima", "baja")).strip().lower()

    if NIVEL_SEVERIDAD.get(severidad, 1) < NIVEL_SEVERIDAD.get(min_sev, 1):
        return None

    nueva_alerta = {
        "fecha": a.get("fecha") or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "hora": a.get("hora") or hora(),
        "tipo": a.get("tipo", "Sin tipo"),
        "severidad": severidad,
        "metodo": a.get("metodo", ""),
        "src": a.get("src", ""),
        "dst": a.get("dst", ""),
        "puerto": a.get("puerto", ""),
        "descripcion": a.get("descripcion", ""),
        "estado": a.get("estado", "Nueva"),
    }
    nuevo_id = db.guardar_alerta(nueva_alerta)
    nueva_alerta["id"] = nuevo_id

    with lock:
        alertas.appendleft(nueva_alerta)
    return nueva_alerta


def _reloj():
    """
    Monitorea de forma periódica el flujo de paquetes cada segundo
    para construir la serie de tiempo que visualiza la gráfica.
    """
    global _contador_segundo
    while True:
        time.sleep(1)
        with lock:
            serie_pps.append(_contador_segundo)
            _contador_segundo = 0


threading.Thread(target=_reloj, daemon=True).start()

# Motor de captura y detección en red (NIDS)
capturador = sniffer.CapturadorRed(registrar_paquete, registrar_alerta, lambda: configuracion)
al_conectar = capturador.iniciar
al_desconectar = capturador.detener

# Hilo de supervisión proactiva en equipo (HIDS)
monitor_hids = hids.MonitorProactivoHIDS(registrar_alerta, intervalo_segundos=4.0)
monitor_hids.start()


# Rutas de autenticación y sesión

@app.route("/api/auth/estado")
def api_auth_estado():
    """Consulta si la sesión actual cuenta con privilegios de administrador."""
    usuario = session.get("usuario")
    return jsonify({
        "autenticado": bool(usuario),
        "usuario": usuario or None,
    })


@app.route("/api/login", methods=["POST"])
def api_login():
    """Valida credenciales de acceso administrativo e inicia sesión en el servidor."""
    if not ADMIN_USUARIO or not ADMIN_PASSWORD:
        return jsonify(
            ok=False,
            mensaje="Las credenciales de administrador no están configuradas en el archivo .env."
        ), 500

    datos = request.json or {}
    usuario = str(datos.get("usuario", "")).strip()
    password = str(datos.get("password", "")).strip()
    ip_origen = request.remote_addr or "127.0.0.1"

    if usuario == ADMIN_USUARIO and password == ADMIN_PASSWORD:
        session["usuario"] = usuario
        intentos_fallidos_login.pop(ip_origen, None)
        return jsonify(ok=True, usuario=usuario, mensaje="Sesión administrativa iniciada correctamente.")

    # Registro y evaluación de intentos fallidos para detección de fuerza bruta
    ahora = time.time()
    cola_intentos = intentos_fallidos_login[ip_origen]
    cola_intentos.append(ahora)
    while cola_intentos and ahora - cola_intentos[0] > 60:
        cola_intentos.popleft()

    if len(cola_intentos) >= 5:
        ultimo_aviso = ultimo_aviso_login_fuerza.get(ip_origen, 0)
        if ahora - ultimo_aviso > 30:
            ultimo_aviso_login_fuerza[ip_origen] = ahora
            ip_dst = (capturador.interfaz_ip if capturador and capturador.interfaz_ip else "127.0.0.1")
            registrar_alerta({
                "tipo": "Fuerza Bruta en Autenticación (Web Login)",
                "severidad": "alta",
                "metodo": "Host IDS (HIDS)",
                "src": ip_origen,
                "dst": ip_dst,
                "puerto": 5000,
                "descripcion": f"La IP {ip_origen} acumuló {len(cola_intentos)} intentos fallidos de autenticación en menos de 60 segundos.",
            })

    return jsonify(ok=False, mensaje="Usuario o contraseña incorrectos."), 401


@app.route("/api/logout", methods=["POST"])
def api_logout():
    """Cierra la sesión administrativa activa y elimina los datos de sesión."""
    session.clear()
    return jsonify(ok=True, mensaje="Sesión finalizada.")


# Rutas de laboratorio y demostración interactiva

@app.route("/demo")
def vista_demo():
    """Entrega la interfaz de laboratorio para pruebas seguras de penetración y NIDS."""
    return render_template("demo.html")


@app.route("/demo/consulta", methods=["GET", "POST"])
def demo_consulta():
    """Endpoint de demostración para evaluar peticiones con parámetros de búsqueda o SQLi/XSS."""
    parametro = request.args.get("q") or (request.form.get("q") if request.form else "") or ""
    return jsonify({
        "ok": True,
        "mensaje": f"Consulta recibida para procesamiento: '{parametro[:80]}'",
        "registros_simulados": [
            {"id": 1, "nombre": "Sensor Perimetral NIDS", "categoria": "Seguridad"},
            {"id": 2, "nombre": "Firewall de Filtrado SPI", "categoria": "Redes"}
        ]
    })


@app.route("/demo/login", methods=["POST"])
def demo_login():
    """Endpoint de demostración para evaluar intentos de acceso y fuerza bruta."""
    datos = request.json or request.form or {}
    usuario = str(datos.get("usuario", "")).strip()
    password = str(datos.get("password", "")).strip()
    ip_origen = request.remote_addr or "127.0.0.1"

    ahora = time.time()
    cola_intentos = intentos_fallidos_login[ip_origen]
    cola_intentos.append(ahora)
    while cola_intentos and ahora - cola_intentos[0] > 60:
        cola_intentos.popleft()

    if len(cola_intentos) >= 5:
        ultimo_aviso = ultimo_aviso_login_fuerza.get(ip_origen, 0)
        if ahora - ultimo_aviso > 30:
            ultimo_aviso_login_fuerza[ip_origen] = ahora
            ip_dst = (capturador.interfaz_ip if capturador and capturador.interfaz_ip else "127.0.0.1")
            registrar_alerta({
                "tipo": "Fuerza Bruta en Autenticación (Web Login)",
                "severidad": "alta",
                "metodo": "Host IDS (HIDS)",
                "src": ip_origen,
                "dst": ip_dst,
                "puerto": 5000,
                "descripcion": f"La IP {ip_origen} acumuló {len(cola_intentos)} intentos fallidos de autenticación en el endpoint de laboratorio en menos de 60 segundos.",
            })

    return jsonify(ok=False, mensaje="Credenciales no válidas en entorno de laboratorio."), 401


# Rutas de la interfaz y servicios API

@app.route("/")
def inicio():
    """Entrega la página principal de la consola de gestión al navegador."""
    return render_template("index.html")


@app.route("/api/hids/puertos")
def api_hids_puertos():
    """
    Consulta y retorna los puertos abiertos en escucha en el host local,
    junto con el proceso y la ruta del ejecutable correspondiente.
    """
    return jsonify(hids.escanear_puertos_locales())


@app.route("/api/hids/telemetria")
def api_hids_telemetria():
    """Consulta métricas de rendimiento y telemetría de hardware del host."""
    return jsonify(hids.obtener_telemetria_sistema())


@app.route("/api/interfaces")
def api_interfaces():
    """
    Consulta y lista las tarjetas de red físicas y virtuales del equipo,
    junto con su dirección IP, velocidad y estado de actividad.
    """
    datos = []
    estados = psutil.net_if_stats()
    for nombre, direcciones in psutil.net_if_addrs().items():
        ipv4 = next((d.address for d in direcciones if d.family.name == "AF_INET"), "")
        st = estados.get(nombre)
        datos.append({
            "nombre": nombre,
            "ip": ipv4,
            "activa": bool(st and st.isup),
            "velocidad": st.speed if st else 0,
        })
    datos.sort(key=lambda x: (not x["activa"], x["ip"] == "", x["nombre"]))
    return jsonify(datos)


def es_administrador():
    """Verifica si el proceso actual cuenta con privilegios de Administrador en Windows."""
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


@app.route("/api/conectar", methods=["POST"])
@requiere_autenticacion
def api_conectar():
    """
    Activa la supervisión en la interfaz de red indicada ejecutando
    la rutina de conexión configurada en el motor.
    """
    interfaz = (request.json or {}).get("interfaz")
    if not interfaz:
        return jsonify(ok=False, mensaje="Selecciona una interfaz de red."), 400
    try:
        al_conectar(interfaz)
    except Exception as e:
        return jsonify(ok=False, mensaje=f"El motor no pudo iniciar: {e}"), 500
    with lock:
        estado.update(conectado=True, interfaz=interfaz, inicio=time.time())

    if es_administrador():
        msg = f"Conectado a {interfaz} en modo promiscuo de red (Privilegios de Administrador activos)."
    else:
        msg = f"Conectado a {interfaz} en modo supervisión. Nota: Para capturar Nmap real en la red, inicia la consola como Administrador."

    return jsonify(ok=True, mensaje=msg)


@app.route("/api/desconectar", methods=["POST"])
@requiere_autenticacion
def api_desconectar():
    """
    Detiene el proceso de captura en la interfaz activa y actualiza
    el estado general del sistema.
    """
    try:
        al_desconectar()
    finally:
        with lock:
            estado.update(conectado=False)
    return jsonify(ok=True, mensaje="Captura detenida")


def obtener_resumen_estado_sistema(modo_stream="POLLING"):
    """
    Construye la estructura de datos consolidada del estado del sistema,
    aplicando el filtro de severidad mínima configurado sobre las alertas visibles.
    """
    with lock:
        min_sev = str(configuracion.get("notificar_severidad_minima", "baja")).strip().lower()
        nivel_min = NIVEL_SEVERIDAD.get(min_sev, 1)

        # Filtrar alertas que cumplan con la severidad mínima seleccionada por el usuario
        alertas_visibles = [
            a for a in alertas
            if NIVEL_SEVERIDAD.get(str(a.get("severidad", "baja")).strip().lower(), 1) >= nivel_min
        ]
        sev = collections.Counter(a["severidad"] for a in alertas_visibles)

        ip_interfaz = getattr(capturador, "interfaz_ip", "") or ""

        return {
            **estado,
            "ip_interfaz": ip_interfaz,
            "duracion": int(time.time() - estado["inicio"]) if estado["conectado"] and estado["inicio"] else 0,
            "pps": list(serie_pps),
            "protocolos": dict(protocolos.most_common(8)),
            "origenes": [{"ip": ip, "n": n} for ip, n in origenes.most_common(6)],
            "paquetes_recientes": list(paquetes_recientes)[:40],
            "alertas_recientes": list(alertas_visibles)[:20],
            "total_alertas": len(alertas_visibles),
            "por_severidad": {
                "alta": sev.get("alta", 0),
                "media": sev.get("media", 0) if nivel_min <= 2 else 0,
                "baja": sev.get("baja", 0) if nivel_min <= 1 else 0,
            },
            "notificar_severidad_minima": min_sev,
            "modo_stream": modo_stream,
        }


@app.route("/api/estado")
def api_estado():
    """
    Devuelve un resumen completo del estado del sistema, volumen de paquetes,
    distribución de protocolos, orígenes frecuentes y alertas recientes.
    """
    return jsonify(obtener_resumen_estado_sistema(modo_stream="POLLING"))


@app.route("/api/stream/estado")
def api_stream_estado():
    """
    Transmite métricas y estado del sistema en tiempo real mediante Server-Sent Events (SSE),
    reduciendo drásticamente la sobrecarga y latencia del sondeo HTTP recurrente.
    """
    def generador():
        while True:
            datos_estado = obtener_resumen_estado_sistema(modo_stream="SSE")
            payload_json = json.dumps(datos_estado, ensure_ascii=False)
            yield f"data: {payload_json}\n\n"
            time.sleep(1.0)

    return Response(
        generador(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        }
    )


@app.route("/api/bitacora")
@app.route("/api/alertas")
def api_bitacora():
    """
    Filtra y retorna los registros de alertas almacenados en la base de datos
    de acuerdo con el nivel de severidad, método, estado y texto de búsqueda suministrados.
    """
    sev = request.args.get("severidad", "").strip() or None
    metodo = request.args.get("metodo", "").strip() or None
    estado = request.args.get("estado", "").strip() or None
    q = request.args.get("q", "").strip() or None
    filas = db.consultar_alertas(limite=1000, severidad=sev, texto=q, metodo=metodo, estado=estado)

    min_sev = str(configuracion.get("notificar_severidad_minima", "baja")).strip().lower()
    nivel_min = NIVEL_SEVERIDAD.get(min_sev, 1)
    if not sev and nivel_min > 1:
        filas = [f for f in filas if NIVEL_SEVERIDAD.get(str(f.get("severidad", "baja")).lower(), 1) >= nivel_min]

    return jsonify(filas)


@app.route("/api/alertas/limpiar", methods=["POST"])
@app.route("/api/bitacora/limpiar", methods=["POST"])
@requiere_autenticacion
def api_alertas_limpiar():
    """Elimina de forma permanente todo el historial de alertas en base de datos y memoria."""
    db.limpiar_todas_alertas()
    with lock:
        alertas.clear()
    return jsonify(ok=True, mensaje="Historial de alertas despejado correctamente.")


@app.route("/api/alertas/marcar_todas", methods=["POST"])
def api_alertas_marcar_todas():
    """Marca todas las alertas pendientes como revisadas en base de datos y memoria."""
    total = db.marcar_todas_alertas_revisadas()
    with lock:
        for a in alertas:
            a["estado"] = "Revisada"
    return jsonify(ok=True, total=total, mensaje=f"Se marcaron {total} alertas como revisadas.")


@app.route("/api/bitacora/<int:id_alerta>", methods=["POST"])
@app.route("/api/alertas/<int:id_alerta>", methods=["POST"])
@requiere_autenticacion
def api_marcar(id_alerta):
    """Actualiza el estado de atención de una alerta dentro de la bitácora y la base de datos."""
    nuevo = (request.json or {}).get("estado", "Revisada")
    actualizado = db.actualizar_estado_alerta(id_alerta, nuevo)
    with lock:
        for a in alertas:
            if a.get("id") == id_alerta:
                a["estado"] = nuevo
                break
    return jsonify(ok=actualizado), (200 if actualizado else 404)


@app.route("/api/bitacora.csv")
@app.route("/api/alertas.csv")
def api_csv():
    """
    Exporta el contenido de la bitácora desde la base de datos en formato CSV
    con soporte opcional de filtros y sanitizando cada celda para evitar inyección de fórmulas.
    """
    sev = request.args.get("severidad", "").strip() or None
    metodo = request.args.get("metodo", "").strip() or None
    estado = request.args.get("estado", "").strip() or None
    q = request.args.get("q", "").strip() or None
    filas = db.consultar_alertas(limite=50000, severidad=sev, texto=q, metodo=metodo, estado=estado)
    buf = io.StringIO()
    campos = ["id", "fecha", "tipo", "severidad", "metodo", "src", "dst", "puerto", "descripcion", "estado"]
    w = csv.DictWriter(buf, fieldnames=campos, extrasaction="ignore")
    w.writeheader()
    for fila in filas:
        fila_saneada = {k: sanitizar_campo_csv(fila.get(k, "")) for k in campos}
        w.writerow(fila_saneada)
    nombre = f"alertas_nids_{datetime.now():%Y%m%d_%H%M}.csv"
    return Response("\ufeff" + buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={nombre}"})


@app.route("/api/config", methods=["GET", "POST"])
def api_config():
    """
    Permite consultar la configuración actual del motor o actualizar
    sus valores previa autenticación y validación estricta de tipos y rangos.
    """
    if request.method == "POST":
        if not session.get("usuario"):
            api_key = request.headers.get("X-API-Key")
            auth_header = request.headers.get("Authorization", "")
            token_bearer = auth_header.split(" ", 1)[1] if auth_header.startswith("Bearer ") else ""
            autorizado_por_token = bool(ADMIN_API_KEY and (api_key == ADMIN_API_KEY or token_bearer == ADMIN_API_KEY))
            if not autorizado_por_token:
                return jsonify(ok=False, mensaje="Autenticación requerida para modificar configuración."), 401

        nuevos = request.json or {}
        errores = []

        # Validación estricta de ventana temporal
        if "ventana_seg" in nuevos:
            try:
                val = int(nuevos["ventana_seg"])
                if 1 <= val <= 300:
                    configuracion["ventana_seg"] = val
                else:
                    errores.append("La ventana de análisis debe estar entre 1 y 300 segundos.")
            except (ValueError, TypeError):
                errores.append("El valor de ventana_seg debe ser numérico.")

        # Validación estricta de umbral de conexiones
        if "umbral_conexiones" in nuevos:
            try:
                val = int(nuevos["umbral_conexiones"])
                if 1 <= val <= 1000:
                    configuracion["umbral_conexiones"] = val
                else:
                    errores.append("El umbral de conexiones debe estar entre 1 y 1000.")
            except (ValueError, TypeError):
                errores.append("El valor de umbral_conexiones debe ser numérico.")

        # Validación de ventana y umbral para barrido de equipos (Ping Sweep)
        if "ventana_ping_sweep_seg" in nuevos:
            try:
                val = int(nuevos["ventana_ping_sweep_seg"])
                if 1 <= val <= 300:
                    configuracion["ventana_ping_sweep_seg"] = val
                else:
                    errores.append("La ventana de ping sweep debe estar entre 1 y 300 segundos.")
            except (ValueError, TypeError):
                errores.append("El valor de ventana_ping_sweep_seg debe ser numérico.")

        if "umbral_ping_sweep" in nuevos:
            try:
                val = int(nuevos["umbral_ping_sweep"])
                if 2 <= val <= 1000:
                    configuracion["umbral_ping_sweep"] = val
                else:
                    errores.append("El umbral de ping sweep debe estar entre 2 y 1000 equipos.")
            except (ValueError, TypeError):
                errores.append("El valor de umbral_ping_sweep debe ser numérico.")

        # Validación de ventana y umbral para fuerza bruta SSH / RDP
        if "ventana_fuerza_bruta_seg" in nuevos:
            try:
                val = int(nuevos["ventana_fuerza_bruta_seg"])
                if 5 <= val <= 600:
                    configuracion["ventana_fuerza_bruta_seg"] = val
                else:
                    errores.append("La ventana de fuerza bruta debe estar entre 5 y 600 segundos.")
            except (ValueError, TypeError):
                errores.append("El valor de ventana_fuerza_bruta_seg debe ser numérico.")

        if "umbral_fuerza_bruta" in nuevos:
            try:
                val = int(nuevos["umbral_fuerza_bruta"])
                if 2 <= val <= 1000:
                    configuracion["umbral_fuerza_bruta"] = val
                else:
                    errores.append("El umbral de fuerza bruta debe estar entre 2 y 1000 intentos.")
            except (ValueError, TypeError):
                errores.append("El valor de umbral_fuerza_bruta debe ser numérico.")

        # Validación de umbral de sondeo reiterado al mismo puerto y consultas DNS
        if "umbral_mismo_puerto" in nuevos:
            try:
                val = int(nuevos["umbral_mismo_puerto"])
                if 2 <= val <= 1000:
                    configuracion["umbral_mismo_puerto"] = val
                else:
                    errores.append("El umbral de sondeo al mismo puerto debe estar entre 2 y 1000.")
            except (ValueError, TypeError):
                errores.append("El valor de umbral_mismo_puerto debe ser numérico.")

        if "umbral_dns" in nuevos:
            try:
                val = int(nuevos["umbral_dns"])
                if 2 <= val <= 5000:
                    configuracion["umbral_dns"] = val
                else:
                    errores.append("El umbral de consultas DNS debe estar entre 2 y 5000.")
            except (ValueError, TypeError):
                errores.append("El valor de umbral_dns debe ser numérico.")

        # Validación estricta de umbral de paquetes por segundo
        if "umbral_pps" in nuevos:
            try:
                val = int(nuevos["umbral_pps"])
                if 1 <= val <= 50000:
                    configuracion["umbral_pps"] = val
                else:
                    errores.append("El umbral de paquetes por segundo debe estar entre 1 y 50000.")
            except (ValueError, TypeError):
                errores.append("El valor de umbral_pps debe ser numérico.")

        # Validación estricta de período de enfriamiento
        if "enfriamiento_seg" in nuevos:
            try:
                val = int(nuevos["enfriamiento_seg"])
                if 1 <= val <= 600:
                    configuracion["enfriamiento_seg"] = val
                else:
                    errores.append("El tiempo de enfriamiento debe estar entre 1 y 600 segundos.")
            except (ValueError, TypeError):
                errores.append("El valor de enfriamiento_seg debe ser numérico.")

        # Validación estricta de severidad mínima
        if "notificar_severidad_minima" in nuevos:
            val = str(nuevos["notificar_severidad_minima"]).strip().lower()
            if val in ("baja", "media", "alta"):
                configuracion["notificar_severidad_minima"] = val
            else:
                errores.append("La severidad mínima debe ser baja, media o alta.")

        # Validación de activación de inspección profunda DPI
        if "inspeccion_dpi" in nuevos:
            try:
                val = int(nuevos["inspeccion_dpi"])
                if val in (0, 1):
                    configuracion["inspeccion_dpi"] = val
                else:
                    errores.append("El parámetro inspeccion_dpi debe ser 1 (activo) o 0 (inactivo).")
            except (ValueError, TypeError):
                errores.append("El valor de inspeccion_dpi debe ser numérico.")

        # Validación de inspección web
        if "inspeccionar_web" in nuevos:
            try:
                val = int(nuevos["inspeccionar_web"])
                if val in (0, 1):
                    configuracion["inspeccionar_web"] = val
                else:
                    errores.append("El parámetro inspeccionar_web debe ser 1 (activo) o 0 (inactivo).")
            except (ValueError, TypeError):
                errores.append("El valor de inspeccionar_web debe ser numérico.")

        # Validación de inspección DNS
        if "inspeccionar_dns" in nuevos:
            try:
                val = int(nuevos["inspeccionar_dns"])
                if val in (0, 1):
                    configuracion["inspeccionar_dns"] = val
                else:
                    errores.append("El parámetro inspeccionar_dns debe ser 1 (activo) o 0 (inactivo).")
            except (ValueError, TypeError):
                errores.append("El valor de inspeccionar_dns debe ser numérico.")

        # Validación estricta de lista blanca de direcciones IP
        if "lista_blanca" in nuevos:
            ips = [ip.strip() for ip in str(nuevos["lista_blanca"]).split(",") if ip.strip()]
            ips_validas = []
            for ip in ips:
                valida, resultado = firewall.validar_ip(ip)
                if valida:
                    ips_validas.append(resultado)
                else:
                    errores.append(f"Dirección IP no válida en lista blanca: {resultado}")
            if not errores or len(ips_validas) == len(ips):
                configuracion["lista_blanca"] = ", ".join(ips_validas)

        if errores:
            return jsonify(ok=False, mensaje="; ".join(errores)), 400

        db.guardar_configuracion(configuracion)
        return jsonify(ok=True, config=configuracion)

    return jsonify(configuracion)


@app.route("/api/limpiar", methods=["POST"])
@requiere_autenticacion
def api_limpiar():
    """Restablece los acumuladores de paquetes y el historial de tráfico."""
    with lock:
        paquetes_recientes.clear()
        protocolos.clear()
        origenes.clear()
        estado.update(paquetes=0, bytes=0)
    return jsonify(ok=True)


@app.route("/api/firewall/bloquear_puerto", methods=["POST"])
@requiere_autenticacion
def api_firewall_bloquear_puerto():
    """Bloquea un puerto local en el Firewall de Windows registrando la auditoría."""
    datos = request.json or {}
    puerto = datos.get("puerto")
    protocolo = datos.get("protocolo", "TCP")
    usuario, ip_origen = obtener_actor_actual()

    if puerto is None:
        return jsonify(ok=False, mensaje="Se requiere indicar el puerto."), 400

    resultado = firewall.bloquear_puerto(puerto, protocolo, usuario=usuario, ip_origen=ip_origen)
    codigo = 200 if resultado.get("ok") else 400
    return jsonify(resultado), codigo


@app.route("/api/firewall/desbloquear_puerto", methods=["POST"])
@requiere_autenticacion
def api_firewall_desbloquear_puerto():
    """Elimina la regla de bloqueo de un puerto registrando el retiro en auditoría."""
    datos = request.json or {}
    puerto = datos.get("puerto")
    protocolo = datos.get("protocolo", "TCP")
    usuario, ip_origen = obtener_actor_actual()

    if puerto is None:
        return jsonify(ok=False, mensaje="Se requiere indicar el puerto."), 400

    resultado = firewall.desbloquear_puerto(puerto, protocolo, usuario=usuario, ip_origen=ip_origen)
    codigo = 200 if resultado.get("ok") else 400
    return jsonify(resultado), codigo


@app.route("/api/firewall/bloquear_ip", methods=["POST"])
@requiere_autenticacion
def api_firewall_bloquear_ip():
    """Bloquea el tráfico proveniente de una dirección IP atacante con registro de auditoría."""
    datos = request.json or {}
    ip = str(datos.get("ip", "")).strip()
    usuario, ip_origen = obtener_actor_actual()

    if not ip:
        return jsonify(ok=False, mensaje="Se requiere indicar la dirección IP."), 400

    resultado = firewall.bloquear_ip(ip, usuario=usuario, ip_origen=ip_origen)
    codigo = 200 if resultado.get("ok") else 400
    return jsonify(resultado), codigo


@app.route("/api/firewall/desbloquear_ip", methods=["POST"])
@requiere_autenticacion
def api_firewall_desbloquear_ip():
    """Elimina la regla de bloqueo para una dirección IP documentando el retiro en auditoría."""
    datos = request.json or {}
    ip = str(datos.get("ip", "")).strip()
    usuario, ip_origen = obtener_actor_actual()

    if not ip:
        return jsonify(ok=False, mensaje="Se requiere indicar la dirección IP."), 400

    resultado = firewall.desbloquear_ip(ip, usuario=usuario, ip_origen=ip_origen)
    codigo = 200 if resultado.get("ok") else 400
    return jsonify(resultado), codigo


@app.route("/api/firewall/reglas")
def api_firewall_reglas():
    """Retorna las reglas activas generadas por el sistema en el Firewall."""
    return jsonify(firewall.listar_reglas_nids())


@app.route("/api/firewall/auditoria")
def api_firewall_auditoria():
    """Retorna el historial completo de auditoría de bloqueos y retiros con soporte para filtros."""
    accion = request.args.get("accion", "").strip() or None
    estado_regla = request.args.get("estado", "").strip() or None
    q = request.args.get("q", "").strip() or None
    return jsonify(firewall.obtener_auditoria(accion=accion, estado=estado_regla, texto=q))


@app.route("/api/firewall/auditoria/limpiar", methods=["POST"])
@requiere_autenticacion
def api_firewall_auditoria_limpiar():
    """Elimina de forma permanente todo el historial de auditoría de mitigación."""
    db.limpiar_toda_auditoria()
    return jsonify(ok=True, mensaje="Historial de auditoría de firewall eliminado correctamente.")


@app.route("/api/firewall/auditoria.csv")
def api_firewall_auditoria_csv():
    """
    Exporta el historial de auditoría de mitigación en formato CSV
    con soporte opcional para filtros y sanitizando cada celda para prevenir inyección de fórmulas.
    """
    accion = request.args.get("accion", "").strip() or None
    estado_regla = request.args.get("estado", "").strip() or None
    q = request.args.get("q", "").strip() or None
    registros = db.consultar_auditoria(limite=50000, accion=accion, estado=estado_regla, texto=q)
    buf = io.StringIO()
    campos = [
        "id", "tipo", "objetivo", "accion", "solicitado_por",
        "ip_origen", "fecha_aplicacion", "fecha_retiro", "retirado_por", "estado", "detalle"
    ]
    w = csv.DictWriter(buf, fieldnames=campos, extrasaction="ignore")
    w.writeheader()
    for reg in registros:
        w.writerow({k: sanitizar_campo_csv(reg.get(k, "")) for k in campos})
    nombre = f"auditoria_firewall_{datetime.now():%Y%m%d_%H%M}.csv"
    return Response("\ufeff" + buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={nombre}"})


@app.route("/api/simular_ataque", methods=["POST"])
@requiere_autenticacion
def api_simular_ataque():
    """
    Ejecuta una ráfaga controlada de escaneo de puertos o inyección profunda (DPI)
    de prueba validando previamente la dirección IP de origen simulada.
    """
    datos = request.get_json(silent=True) or {}
    ip = str(datos.get("ip", "192.168.1.185")).strip()
    tipo = str(datos.get("tipo", "escaneo")).strip().lower()

    valida, res_ip = firewall.validar_ip(ip)
    if not valida:
        return jsonify(ok=False, mensaje=f"Dirección IP no válida para simulación: {res_ip}"), 400

    if tipo == "escaneo":
        capturador.simular_ataque_escaneo(res_ip)
        mensaje = f"Ráfaga de escaneo de puertos simulada desde {res_ip}"
    elif tipo == "ping_sweep":
        capturador.simular_ping_sweep(res_ip)
        mensaje = f"Barrido de equipos (Ping Sweep) simulado desde {res_ip}"
    elif tipo == "fuerza_bruta_ssh":
        capturador.simular_fuerza_bruta(servicio="ssh", ip_atacante=res_ip)
        mensaje = f"Fuerza bruta SSH (puerto 22) simulada desde {res_ip}"
    elif tipo == "fuerza_bruta_rdp":
        capturador.simular_fuerza_bruta(servicio="rdp", ip_atacante=res_ip)
        mensaje = f"Fuerza bruta RDP (puerto 3389) simulada desde {res_ip}"
    elif tipo == "syn_flood":
        capturador.simular_inundacion(tipo="syn", ip_atacante=res_ip)
        mensaje = f"Inundación de tráfico SYN simulada desde {res_ip}"
    elif tipo == "icmp_flood":
        capturador.simular_inundacion(tipo="icmp", ip_atacante=res_ip)
        mensaje = f"Inundación de tráfico ICMP simulada desde {res_ip}"
    elif tipo == "telnet":
        capturador.simular_telnet(res_ip)
        mensaje = f"Intento de conexión Telnet (puerto 23) simulado desde {res_ip}"
    else:
        capturador.simular_ataque_dpi(tipo=tipo, ip_atacante=res_ip)
        mensaje = f"Ataque simulado de tipo '{tipo}' (DPI) generado desde {res_ip}"

    return jsonify(ok=True, mensaje=mensaje, tipo=tipo)


if __name__ == "__main__":
    # Inicio del servidor web (configurable mediante NIDS_HOST y NIDS_PORT)
    host_servidor = os.environ.get("NIDS_HOST", "0.0.0.0")
    puerto_servidor = int(os.environ.get("NIDS_PORT", 5000))
    app.run(host=host_servidor, port=puerto_servidor, debug=False, threaded=True)
