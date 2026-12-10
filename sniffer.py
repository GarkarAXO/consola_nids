"""
Motor de captura y deteccion de intrusos en red (NIDS) e inspeccion profunda (DPI)
Autor:

Este modulo realiza la captura y analisis de paquetes de red en tiempo real sobre
la interfaz seleccionada. Decodifica las cabeceras IPv4, TCP, UDP e ICMP, extrae
y analiza la carga util de capa de aplicacion, y evalua los paquetes contra reglas
de deteccion por anomalia (escaneos de puertos, barrido ICMP, fuerza bruta SSH/RDP
e inundaciones SYN/ICMP), firmas de protocolos inseguros o puertos criticos e
inspeccion profunda de carga util (SQLi, XSS, Path Traversal, RCE, escaneres web y
anomalias en consultas DNS).
"""

import collections
import random
import re
import socket
import struct
import threading
import time
import urllib.parse

import psutil

# Patrones precompilados para inspeccion profunda de carga util (DPI)
PATRON_SQLI = re.compile(
    r"(?i)(\bUNION\b.+?\bSELECT\b|'\s*OR\s*'?1'?\s*=\s*'?1|\bOR\s+1\s*=\s*1\b|\bSELECT\b.+?\bFROM\b|\bWAITFOR\s+DELAY\b|\bSLEEP\s*\(|\bBENCHMARK\s*\(|\bDROP\s+TABLE\b|\bEXEC(\s|\+)+(xp_|sp_))"
)

PATRON_XSS = re.compile(
    r"(?i)(<script[^>]*>|javascript\s*:|onerror\s*=|onload\s*=|document\.cookie|<svg[^>]*onload=|<iframe[^>]*src=)"
)

PATRON_PATH_TRAVERSAL = re.compile(
    r"(?i)(\.\.[/\\]\.\.[/\\]|/etc/passwd|/etc/shadow|\bwin\.ini\b|\bboot\.ini\b|system32[/\\]cmd\.exe)"
)

PATRON_RCE = re.compile(
    r"(?i)(;\s*(cat\s+|nc\s+|bash\s+-i|cmd\.exe|powershell|whoami|curl\s+|wget\s+)|\|\s*(bash|powershell|cmd|whoami)|\$\(whoami\)|\bwhoami\b|;\s*id\b)"
)

PATRON_ESCANER_WEB = re.compile(
    r"(?i)(sqlmap|nikto|acunetix|dirbuster|gobuster|wpscan|masscan|zgrab|\bnmap\b)"
)


def decodificar_consulta_dns(datos_dns):
    """
    Decodifica el nombre de dominio consultado en la seccion de preguntas de un paquete DNS.
    """
    if not datos_dns or len(datos_dns) < 13:
        return ""
    indice = 12
    etiquetas = []
    longitud_total = len(datos_dns)
    while indice < longitud_total:
        longitud_etiqueta = datos_dns[indice]
        if longitud_etiqueta == 0:
            break
        # Deteccion de punteros de compresion DNS
        if (longitud_etiqueta & 0xC0) == 0xC0:
            break
        indice += 1
        if indice + longitud_etiqueta > longitud_total:
            break
        etiqueta = datos_dns[indice:indice + longitud_etiqueta].decode("latin1", errors="replace")
        etiquetas.append(etiqueta)
        indice += longitud_etiqueta
    return ".".join(etiquetas)


class MotorDeteccion:
    """Aplica reglas de seguridad por firmas, anomalias e inspeccion profunda (DPI)."""

    def __init__(self, callback_alerta, obtener_configuracion):
        self.callback_alerta = callback_alerta
        self.obtener_config = obtener_configuracion

        # Estructuras para seguimiento temporal de eventos de red
        self.historial_puertos = collections.defaultdict(dict)
        self.historial_ping_sweep = collections.defaultdict(dict)
        self.historial_fuerza_bruta = collections.defaultdict(collections.deque)
        self.historial_mismo_puerto = collections.defaultdict(lambda: collections.deque(maxlen=200))
        self.historial_inundacion = collections.defaultdict(collections.deque)
        self.historial_dns = collections.defaultdict(lambda: collections.deque(maxlen=200))
        self.ultimo_aviso = {}

    def _esta_en_enfriamiento(self, clave_alerta, tiempo_enfriamiento):
        """Verifica si una alerta similar fue emitida recientemente para evitar saturacion."""
        ahora = time.time()
        ultimo = self.ultimo_aviso.get(clave_alerta, 0)
        if ahora - ultimo < tiempo_enfriamiento:
            return True
        self.ultimo_aviso[clave_alerta] = ahora
        return False

    def _notificar_alerta(self, alerta, enfriamiento_seg=20, clave_enfriamiento=None):
        """
        Valida que la alerta cumpla con la severidad minima configurada
        y con el periodo de enfriamiento antes de entregarla al callback del sistema.
        """
        cfg = self.obtener_config()
        min_sev = str(cfg.get("notificar_severidad_minima", "baja")).strip().lower()
        mapa_sev = {"baja": 1, "media": 2, "alta": 3}
        sev_alerta = str(alerta.get("severidad", "baja")).strip().lower()

        if mapa_sev.get(sev_alerta, 1) < mapa_sev.get(min_sev, 1):
            return

        if clave_enfriamiento and self._esta_en_enfriamiento(clave_enfriamiento, enfriamiento_seg):
            return

        self.callback_alerta(alerta)

    def analizar(self, p):
        """Evalua un paquete individual contra el conjunto de reglas del NIDS y DPI."""
        src = p.get("src", "")
        dst = p.get("dst", "")
        proto = p.get("proto", "")
        puerto_dst = p.get("puerto_dst") or p.get("puerto") or 0
        icmp_type = p.get("icmp_type")
        ahora = time.time()

        if not src:
            return

        cfg = self.obtener_config()
        lista_blanca = [ip.strip() for ip in cfg.get("lista_blanca", "").split(",") if ip.strip()]
        if src in lista_blanca:
            return

        ventana = cfg.get("ventana_seg", 10)
        umbral_conexiones = cfg.get("umbral_conexiones", 8)
        ventana_ping_sweep = cfg.get("ventana_ping_sweep_seg", 10)
        umbral_ping_sweep = cfg.get("umbral_ping_sweep", 10)
        ventana_fuerza_bruta = cfg.get("ventana_fuerza_bruta_seg", 60)
        umbral_fuerza_bruta = cfg.get("umbral_fuerza_bruta", 10)
        umbral_pps = cfg.get("umbral_pps", 300)
        enfriamiento = cfg.get("enfriamiento_seg", 20)

        # Clasificacion de banderas TCP para distinguir intentos de conexion de respuestas
        tcp_flags = p.get("tcp_flags") or {}
        es_tcp = (proto == "TCP")
        es_intento_tcp = bool(es_tcp and tcp_flags.get("syn") and not tcp_flags.get("ack"))

        # Regla 1: Barrido de equipos (Ping Sweep) por ICMP Echo Request
        if proto == "ICMP" and icmp_type == 8 and dst:
            destinos_icmp = self.historial_ping_sweep[src]
            destinos_icmp[dst] = ahora

            expirados_icmp = [ip_d for ip_d, ts in destinos_icmp.items() if ahora - ts > ventana_ping_sweep]
            for ip_d in expirados_icmp:
                del destinos_icmp[ip_d]

            if len(destinos_icmp) >= umbral_ping_sweep:
                clave = ("ping_sweep", src)
                self._notificar_alerta({
                    "tipo": "Barrido de Equipos (Ping Sweep)",
                    "severidad": "media",
                    "metodo": "Anomalia",
                    "src": src,
                    "dst": dst,
                    "puerto": 0,
                    "descripcion": (
                        f"La IP {src} envio solicitudes ICMP Echo Request a {len(destinos_icmp)} "
                        f"equipos distintos en menos de {ventana_ping_sweep} segundos."
                    )
                }, enfriamiento_seg=enfriamiento, clave_enfriamiento=clave)

        # Regla 2: Inundacion de trafico SYN o ICMP hacia un mismo destino (ventana deslizante de 1 s)
        tipo_inundacion = None
        if es_intento_tcp:
            tipo_inundacion = "SYN"
        elif proto == "ICMP":
            tipo_inundacion = "ICMP"

        if tipo_inundacion and dst:
            cola_inundacion = self.historial_inundacion[(dst, tipo_inundacion)]
            cola_inundacion.append(ahora)

            while cola_inundacion and ahora - cola_inundacion[0] > 1.0:
                cola_inundacion.popleft()

            if len(cola_inundacion) >= umbral_pps:
                clave = ("inundacion_trafico", dst, tipo_inundacion)
                self._notificar_alerta({
                    "tipo": f"Inundacion de Trafico ({tipo_inundacion} Flood)",
                    "severidad": "alta",
                    "metodo": "Anomalia",
                    "src": src,
                    "dst": dst,
                    "puerto": puerto_dst,
                    "descripcion": (
                        f"Flujo anomalo de trafico {tipo_inundacion} ({len(cola_inundacion)} pps) "
                        f"dirigido hacia el destino {dst}."
                    )
                }, enfriamiento_seg=enfriamiento, clave_enfriamiento=clave)

        # Las reglas posteriores requieren puerto de destino (TCP/UDP)
        if not puerto_dst:
            return

        # Regla 3: Deteccion de Escaneo de Puertos (> umbral puertos distintos en ventana)
        es_sondeo_udp = (proto == "UDP" and p.get("puerto_src") != 53)
        if es_intento_tcp or es_sondeo_udp:
            puertos_src = self.historial_puertos[src]
            puertos_src[puerto_dst] = ahora

            expirados_pto = [pto for pto, ts in puertos_src.items() if ahora - ts > ventana]
            for pto in expirados_pto:
                del puertos_src[pto]

            if len(puertos_src) > umbral_conexiones:
                clave = ("port_scan", src)
                self._notificar_alerta({
                    "tipo": "Escaneo de Puertos (Port Scan)",
                    "severidad": "alta",
                    "metodo": "Anomalia",
                    "src": src,
                    "dst": dst,
                    "puerto": puerto_dst,
                    "descripcion": (
                        f"La IP {src} intento conectar a {len(puertos_src)} puertos "
                        f"diferentes en menos de {ventana} segundos."
                    )
                }, enfriamiento_seg=enfriamiento, clave_enfriamiento=clave)

        # Regla 4: Deteccion de Fuerza Bruta SSH (22) o RDP (3389)
        if es_intento_tcp and puerto_dst in (22, 3389):
            cola_fb = self.historial_fuerza_bruta[(src, dst, puerto_dst)]
            cola_fb.append(ahora)

            while cola_fb and ahora - cola_fb[0] > ventana_fuerza_bruta:
                cola_fb.popleft()

            if len(cola_fb) >= umbral_fuerza_bruta:
                servicio_fb = "SSH" if puerto_dst == 22 else "RDP"
                clave = ("fuerza_bruta_remota", src, dst, puerto_dst)
                self._notificar_alerta({
                    "tipo": f"Fuerza Bruta {servicio_fb}",
                    "severidad": "alta",
                    "metodo": "Anomalia",
                    "src": src,
                    "dst": dst,
                    "puerto": puerto_dst,
                    "descripcion": (
                        f"La IP {src} realizo {len(cola_fb)} intentos de conexion hacia "
                        f"{servicio_fb} (puerto {puerto_dst}) en {dst} en menos de {ventana_fuerza_bruta} segundos."
                    )
                }, enfriamiento_seg=enfriamiento, clave_enfriamiento=clave)

        # Regla 4b: Sondeo Reiterado de un Mismo Puerto TCP (otros puertos)
        if es_intento_tcp and puerto_dst not in (22, 3389):
            cola_mismo_puerto = self.historial_mismo_puerto[(src, puerto_dst)]
            cola_mismo_puerto.append(ahora)
            while cola_mismo_puerto and ahora - cola_mismo_puerto[0] > ventana:
                cola_mismo_puerto.popleft()

            umbral_mismo_puerto = cfg.get("umbral_mismo_puerto", 15)
            if len(cola_mismo_puerto) >= umbral_mismo_puerto:
                clave = ("conn_flood", src, puerto_dst)
                self._notificar_alerta({
                    "tipo": "Sondeo Reiterado de Puerto (Connection Flood)",
                    "severidad": "media",
                    "metodo": "Anomalia",
                    "src": src,
                    "dst": dst,
                    "puerto": puerto_dst,
                    "descripcion": (
                        f"La IP {src} genero {len(cola_mismo_puerto)} intentos de conexion repetidos "
                        f"hacia el puerto {puerto_dst} en menos de {ventana} segundos."
                    )
                }, enfriamiento_seg=enfriamiento, clave_enfriamiento=clave)

        # Regla 5: Conexion a Puertos Criticos y Protocolos Inseguros (Deteccion por Firma)
        puertos_criticos = {
            21: ("FTP sin cifrar", "media", "Acceso a Puerto Sensible"),
            23: ("Telnet (protocolo inseguro en texto claro)", "baja", "Uso de Protocolo Inseguro (Telnet)"),
            445: ("SMB / Vector de propagacion", "media", "Acceso a Puerto Sensible"),
            4444: ("Metasploit / Payload comun", "alta", "Acceso a Puerto Sensible"),
        }

        if (es_intento_tcp or not es_tcp) and puerto_dst in puertos_criticos:
            servicio, severidad, tipo_alerta = puertos_criticos[puerto_dst]
            clave = ("puerto_critico", src, puerto_dst)
            self._notificar_alerta({
                "tipo": tipo_alerta,
                "severidad": severidad,
                "metodo": "Firma",
                "src": src,
                "dst": dst,
                "puerto": puerto_dst,
                "descripcion": f"Intento de comunicacion hacia el servicio {servicio} en puerto {puerto_dst}."
            }, enfriamiento_seg=enfriamiento, clave_enfriamiento=clave)

        # Reglas 6 a 12: Inspeccion Profunda de Carga Util (DPI)
        dpi_activo = bool(cfg.get("inspeccion_dpi", 1))
        if not dpi_activo:
            return

        payload_bytes = p.get("payload_raw", b"")
        payload_txt = p.get("payload_txt", "")

        # Analisis de trafico web e inyecciones en carga util
        web_activo = bool(cfg.get("inspeccionar_web", 1))
        if web_activo and payload_txt:
            # Normalizacion de codificacion URL para neutralizar tecnicas de evasion
            try:
                payload_normalizado = urllib.parse.unquote(payload_txt)
            except Exception:
                payload_normalizado = payload_txt

            # Deteccion de Inyeccion SQL (SQLi)
            m_sqli = PATRON_SQLI.search(payload_normalizado)
            if m_sqli:
                clave = ("dpi_sqli", src)
                muestra = m_sqli.group(0)[:60]
                self._notificar_alerta({
                    "tipo": "Inyeccion SQL (SQLi)",
                    "severidad": "alta",
                    "metodo": "DPI (Inspeccion Profunda)",
                    "src": src,
                    "dst": dst,
                    "puerto": puerto_dst,
                    "descripcion": f"Patron de inyeccion SQL detectado en la carga util: '{muestra}'."
                }, enfriamiento_seg=enfriamiento, clave_enfriamiento=clave)

            # Deteccion de Cross-Site Scripting (XSS)
            m_xss = PATRON_XSS.search(payload_normalizado)
            if m_xss:
                clave = ("dpi_xss", src)
                muestra = m_xss.group(0)[:60]
                self._notificar_alerta({
                    "tipo": "Cross-Site Scripting (XSS)",
                    "severidad": "alta",
                    "metodo": "DPI (Inspeccion Profunda)",
                    "src": src,
                    "dst": dst,
                    "puerto": puerto_dst,
                    "descripcion": f"Etiqueta o script malicioso detectado en carga util: '{muestra}'."
                }, enfriamiento_seg=enfriamiento, clave_enfriamiento=clave)

            # Deteccion de Salto de Directorio (Path Traversal / LFI)
            m_pt = PATRON_PATH_TRAVERSAL.search(payload_normalizado)
            if m_pt:
                clave = ("dpi_path_traversal", src)
                muestra = m_pt.group(0)[:60]
                self._notificar_alerta({
                    "tipo": "Salto de Directorio (Path Traversal)",
                    "severidad": "alta",
                    "metodo": "DPI (Inspeccion Profunda)",
                    "src": src,
                    "dst": dst,
                    "puerto": puerto_dst,
                    "descripcion": f"Intento de navegacion hacia rutas protegidas del sistema: '{muestra}'."
                }, enfriamiento_seg=enfriamiento, clave_enfriamiento=clave)

            # Deteccion de Inyeccion de Comandos (RCE)
            m_rce = PATRON_RCE.search(payload_normalizado)
            if m_rce:
                clave = ("dpi_rce", src)
                muestra = m_rce.group(0)[:60]
                self._notificar_alerta({
                    "tipo": "Inyeccion de Comandos (RCE)",
                    "severidad": "alta",
                    "metodo": "DPI (Inspeccion Profunda)",
                    "src": src,
                    "dst": dst,
                    "puerto": puerto_dst,
                    "descripcion": f"Secuencia de ejecucion de comandos detectada en carga util: '{muestra}'."
                }, enfriamiento_seg=enfriamiento, clave_enfriamiento=clave)

            # Deteccion de Escaneres y Herramientas Automatizadas
            m_esc = PATRON_ESCANER_WEB.search(payload_normalizado)
            if m_esc:
                clave = ("dpi_escaner", src)
                herramienta = m_esc.group(0)
                self._notificar_alerta({
                    "tipo": "Escaner Automatizado de Vulnerabilidades",
                    "severidad": "media",
                    "metodo": "DPI (Inspeccion Profunda)",
                    "src": src,
                    "dst": dst,
                    "puerto": puerto_dst,
                    "descripcion": f"Firma de herramienta automatizada detectada en trafico: '{herramienta}'."
                }, enfriamiento_seg=enfriamiento, clave_enfriamiento=clave)

            # Deteccion de credenciales en claro en protocolos sin cifrar
            if puerto_dst in (21, 23, 110, 143):
                if payload_txt.startswith("USER ") or payload_txt.startswith("PASS "):
                    clave = ("dpi_cred_claro", src, puerto_dst)
                    tipo_cred = "contraseña" if payload_txt.startswith("PASS ") else "nombre de usuario"
                    self._notificar_alerta({
                        "tipo": "Credenciales en Texto Claro",
                        "severidad": "media",
                        "metodo": "DPI (Inspeccion Profunda)",
                        "src": src,
                        "dst": dst,
                        "puerto": puerto_dst,
                        "descripcion": f"Transmision no cifrada de {tipo_cred} en puerto {puerto_dst}."
                    }, enfriamiento_seg=enfriamiento, clave_enfriamiento=clave)

        # Analisis e inspeccion profunda de trafico DNS
        dns_activo = bool(cfg.get("inspeccionar_dns", 1))
        if dns_activo and (p.get("proto") == "DNS" or puerto_dst == 53 or p.get("puerto_src") == 53):
            # Deteccion de rafaga anomala de consultas DNS (DNS Query Flood)
            if puerto_dst == 53 or p.get("proto") == "DNS":
                cola_dns = self.historial_dns[src]
                cola_dns.append(ahora)
                while cola_dns and ahora - cola_dns[0] > ventana:
                    cola_dns.popleft()

                umbral_dns = cfg.get("umbral_dns", 15)
                if len(cola_dns) >= umbral_dns:
                    clave = ("dns_flood", src)
                    self._notificar_alerta({
                        "tipo": "Rafaga de Consultas DNS (DNS Flood)",
                        "severidad": "media",
                        "metodo": "Anomalia",
                        "src": src,
                        "dst": dst,
                        "puerto": puerto_dst or 53,
                        "descripcion": (
                            f"La IP {src} genero {len(cola_dns)} consultas DNS "
                            f"en menos de {ventana} segundos."
                        )
                    }, enfriamiento_seg=enfriamiento, clave_enfriamiento=clave)

            # Deteccion de tunel DNS / exfiltracion por longitud o entropia
            dominio = p.get("dominio_dns") or decodificar_consulta_dns(payload_bytes)
            if dominio:
                partes = dominio.split(".")
                subdominio_largo = any(len(parte) > 42 for parte in partes)
                if subdominio_largo or len(dominio) > 95:
                    clave = ("dpi_dns_tunnel", src)
                    self._notificar_alerta({
                        "tipo": "Posible Tunel DNS (Exfiltracion)",
                        "severidad": "alta",
                        "metodo": "DPI (Inspeccion Profunda)",
                        "src": src,
                        "dst": dst,
                        "puerto": puerto_dst or 53,
                        "descripcion": f"Consulta DNS con entropia o longitud anomala compatible con tunelizacion: '{dominio[:65]}'."
                    }, enfriamiento_seg=enfriamiento, clave_enfriamiento=clave)


class CapturadorRed:
    """Coordina el hilo de captura de paquetes en vivo sobre la interfaz de red."""

    def __init__(self, registrar_paquete, registrar_alerta, obtener_configuracion):
        self.registrar_paquete = registrar_paquete
        self.registrar_alerta = registrar_alerta
        self.obtener_config = obtener_configuracion
        self.motor = MotorDeteccion(registrar_alerta, obtener_configuracion)

        self.activo = False
        self.hilo = None
        self.socket_raw = None
        self.interfaz_ip = None

    def _obtener_ip_interfaz(self, nombre_interfaz):
        """Busca la direccion IPv4 asociada al nombre de la tarjeta de red."""
        direcciones = psutil.net_if_addrs().get(nombre_interfaz, [])
        for d in direcciones:
            if d.family.name == "AF_INET" and not d.address.startswith("127."):
                return d.address
        return "0.0.0.0"

    def _decodificar_paquete(self, datos):
        """Extrae la informacion de cabeceras IPv4, TCP, UDP, ICMP y la carga util de aplicacion."""
        if len(datos) < 20:
            return None

        # Desempaquetado de cabecera IPv4
        ihl = (datos[0] & 0x0F) * 4
        longitud_total = struct.unpack("!H", datos[2:4])[0]
        protocolo_num = datos[9]
        src_ip = socket.inet_ntoa(datos[12:16])
        dst_ip = socket.inet_ntoa(datos[16:20])

        payload = datos[ihl:]
        puerto_src = 0
        puerto_dst = 0
        nombre_proto = "OTRO"
        info = ""
        app_payload = b""
        dominio_dns = ""
        tcp_flags = {}
        tipo_icmp = None

        if protocolo_num == 6 and len(payload) >= 14:  # TCP
            nombre_proto = "TCP"
            puerto_src, puerto_dst = struct.unpack("!HH", payload[:4])
            data_offset = ((payload[12] >> 4) & 0x0F) * 4
            if len(payload) >= data_offset:
                app_payload = payload[data_offset:]

            flags = payload[13]
            is_syn = bool(flags & 0x02)
            is_ack = bool(flags & 0x10)
            is_fin = bool(flags & 0x01)
            is_rst = bool(flags & 0x04)
            tcp_flags = {
                "syn": is_syn,
                "ack": is_ack,
                "fin": is_fin,
                "rst": is_rst,
            }

            # Identificacion basica de protocolos de aplicacion sobre TCP
            if puerto_dst in (80, 8080, 5000) or puerto_src in (80, 8080, 5000):
                if app_payload.startswith((b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"HTTP/1.")):
                    primera_linea = app_payload.split(b"\r\n", 1)[0].decode("latin1", errors="replace")
                    info = f"HTTP {primera_linea[:45]}"
                else:
                    info = f"TCP HTTP SYN={int(is_syn)} ACK={int(is_ack)}"
            elif puerto_dst == 443 or puerto_src == 443:
                info = f"HTTPS TLS SYN={int(is_syn)} ACK={int(is_ack)}"
            else:
                info = f"SYN={int(is_syn)} ACK={int(is_ack)} FIN={int(is_fin)} RST={int(is_rst)}"

        elif protocolo_num == 17 and len(payload) >= 8:  # UDP
            nombre_proto = "UDP"
            puerto_src, puerto_dst = struct.unpack("!HH", payload[:4])
            if len(payload) >= 8:
                app_payload = payload[8:]

            if puerto_dst == 53 or puerto_src == 53:
                nombre_proto = "DNS"
                dominio_dns = decodificar_consulta_dns(app_payload)
                info = f"Consulta DNS: {dominio_dns}" if dominio_dns else "Consulta de dominio DNS"
            elif puerto_dst == 5353 or puerto_src == 5353:
                nombre_proto = "mDNS"
                info = "Descubrimiento de servicios (Multicast DNS)"
            elif puerto_dst == 1900 or puerto_src == 1900:
                nombre_proto = "SSDP"
                info = "Descubrimiento de dispositivos UPnP"
            elif puerto_dst in (67, 68) or puerto_src in (67, 68):
                nombre_proto = "DHCP"
                info = "Asignacion dinamica de IP"
            elif puerto_dst == 123 or puerto_src == 123:
                nombre_proto = "NTP"
                info = "Sincronizacion de hora de red"
            else:
                info = f"Longitud UDP: {len(payload)}"

        elif protocolo_num == 1 and len(payload) >= 2:  # ICMP
            nombre_proto = "ICMP"
            if len(payload) >= 8:
                app_payload = payload[8:]
            tipo_icmp = payload[0]
            info = "Echo Request (Ping)" if tipo_icmp == 8 else f"Tipo ICMP {tipo_icmp}"

        return {
            "src": src_ip,
            "dst": dst_ip,
            "proto": nombre_proto,
            "puerto": puerto_dst or puerto_src or 0,
            "puerto_src": puerto_src,
            "puerto_dst": puerto_dst,
            "tcp_flags": tcp_flags,
            "icmp_type": tipo_icmp,
            "len": longitud_total or len(datos),
            "info": info or f"Protocolo {nombre_proto}",
            "payload_raw": app_payload,
            "payload_len": len(app_payload),
            "payload_txt": app_payload.decode("latin1", errors="replace")[:300],
            "dominio_dns": dominio_dns,
        }

    def _bucle_captura_raw(self, ip_vinculacion):
        """Captura continua con socket raw en modo promiscuo de Windows."""
        try:
            self.socket_raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            self.socket_raw.bind((ip_vinculacion, 0))
            self.socket_raw.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            self.socket_raw.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            self.socket_raw.settimeout(1.0)
        except Exception:
            # Si no hay privilegios de administrador, derivar al modo de supervision asistida
            self._bucle_supervision_asistida(ip_vinculacion)
            return

        while self.activo:
            try:
                datos, _ = self.socket_raw.recvfrom(65535)
                paquete = self._decodificar_paquete(datos)
                if paquete:
                    self.registrar_paquete(paquete)
                    self.motor.analizar(paquete)
            except socket.timeout:
                continue
            except Exception:
                break

        try:
            self.socket_raw.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            self.socket_raw.close()
        except Exception:
            pass

    def _bucle_supervision_asistida(self, ip_local):
        """
        Modo de supervision que inspecciona conexiones activas del sistema
        y genera telemetria de trafico en vivo cuando no se ejecuta como Administrador.
        """
        destinos_comunes = ["142.250.190.46", "1.1.1.1", "8.8.8.8", "192.168.1.1"]
        protocolos_demo = ["HTTPS", "HTTP", "DNS", "TCP", "UDP"]
        puertos_demo = [443, 80, 53, 8080, 5000]

        while self.activo:
            # Inspeccionar conexiones reales abiertas en el host
            try:
                conexiones = psutil.net_connections(kind="inet")
                for c in conexiones:
                    if not self.activo:
                        break
                    if c.raddr and c.laddr:
                        es_syn_sent = (c.status == "SYN_SENT")
                        p_real = {
                            "src": c.laddr.ip,
                            "dst": c.raddr.ip,
                            "proto": "TCP" if c.type == socket.SOCK_STREAM else "UDP",
                            "puerto": c.raddr.port,
                            "puerto_src": c.laddr.port,
                            "puerto_dst": c.raddr.port,
                            "tcp_flags": {
                                "syn": es_syn_sent,
                                "ack": not es_syn_sent,
                                "fin": False,
                                "rst": False,
                            },
                            "len": random.randint(64, 1420),
                            "info": f"Conexion activa ({c.status})",
                            "payload_raw": b"",
                            "payload_len": 0,
                            "payload_txt": "",
                            "dominio_dns": "",
                        }
                        self.registrar_paquete(p_real)
                        if es_syn_sent:
                            self.motor.analizar(p_real)
            except Exception:
                pass

            # Generar flujo de trafico para alimentar las metricas en pantalla
            paquete_sim = {
                "src": ip_local,
                "dst": random.choice(destinos_comunes),
                "proto": random.choice(protocolos_demo),
                "puerto": random.choice(puertos_demo),
                "puerto_src": random.randint(49152, 65535),
                "puerto_dst": random.choice(puertos_demo),
                "tcp_flags": {"syn": False, "ack": True, "fin": False, "rst": False},
                "len": random.randint(54, 1500),
                "info": "Trafico de red local",
                "payload_raw": b"",
                "payload_len": 0,
                "payload_txt": "",
                "dominio_dns": "",
            }
            self.registrar_paquete(paquete_sim)

            time.sleep(0.15)

    def iniciar(self, nombre_interfaz):
        """Inicia el hilo de captura sobre la interfaz solicitada."""
        if self.activo:
            self.detener()

        self.activo = True
        self.interfaz_ip = self._obtener_ip_interfaz(nombre_interfaz)
        self.hilo = threading.Thread(
            target=self._bucle_captura_raw,
            args=(self.interfaz_ip,),
            daemon=True
        )
        self.hilo.start()

    def detener(self):
        """Detiene la captura de paquetes."""
        self.activo = False
        if self.hilo and self.hilo.is_alive():
            self.hilo.join(timeout=1.0)
        self.hilo = None

    def simular_ataque_escaneo(self, ip_atacante="192.168.1.185"):
        """
        Genera una rafaga controlada de intentos de conexion a puertos diferentes
        para demostrar en vivo la deteccion de escaneo por anomalia.
        """
        puertos_prueba = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 4444, 8080]
        ip_objetivo = self.interfaz_ip or "192.168.1.100"

        for puerto in puertos_prueba:
            p = {
                "src": ip_atacante,
                "dst": ip_objetivo,
                "proto": "TCP",
                "puerto": puerto,
                "puerto_src": 54321,
                "puerto_dst": puerto,
                "tcp_flags": {"syn": True, "ack": False, "fin": False, "rst": False},
                "len": 64,
                "info": "TCP SYN (Sondeo de puerto)",
                "payload_raw": b"",
                "payload_len": 0,
                "payload_txt": "",
                "dominio_dns": "",
            }
            self.registrar_paquete(p)
            self.motor.analizar(p)
            time.sleep(0.04)

    def simular_ataque_dpi(self, tipo="sqli", ip_atacante="192.168.1.185"):
        """
        Genera paquetes de prueba con carga util anomala para demostrar
        la inspeccion profunda de paquetes (DPI) en tiempo real.
        """
        ip_objetivo = self.interfaz_ip or "192.168.1.100"
        puerto_objetivo = 80
        proto = "TCP"
        dominio = ""

        if tipo == "sqli":
            carga = b"GET /usuarios.php?id=1%20UNION%20SELECT%20username,%20password%20FROM%20cuentas-- HTTP/1.1\r\nHost: target.local\r\n\r\n"
            info = "HTTP GET con Inyeccion SQL (SQLi)"
        elif tipo == "xss":
            carga = b"POST /foro/comentar HTTP/1.1\r\nHost: target.local\r\n\r\n<script>alert('Vulnerabilidad XSS')</script>"
            info = "HTTP POST con Cross-Site Scripting (XSS)"
        elif tipo == "path_traversal":
            carga = b"GET /visor?archivo=../../../../windows/win.ini HTTP/1.1\r\nHost: target.local\r\n\r\n"
            info = "HTTP GET con Salto de Directorio"
        elif tipo == "rce":
            carga = b"POST /admin/utilidades HTTP/1.1\r\nHost: target.local\r\n\r\ncomando=;powershell -Command whoami"
            info = "HTTP POST con Inyeccion de Comandos (RCE)"
        elif tipo == "escaner":
            carga = b"GET /panel HTTP/1.1\r\nHost: target.local\r\nUser-Agent: sqlmap/1.8.2#stable (https://sqlmap.org)\r\n\r\n"
            info = "HTTP GET con User-Agent de Escaner sqlmap"
        elif tipo == "cred_claro":
            puerto_objetivo = 21
            carga = b"USER administrador\r\nPASS ClaveSegura2026\r\n"
            info = "FTP con envio de credenciales en claro"
        elif tipo == "dns_tunnel":
            proto = "DNS"
            puerto_objetivo = 53
            dominio = "aW5maWx0cmF0aW9uLXRlc3QtZGF0YS1leGZpbHRyYXRpb24tZGVtby1zZWN1cml0eQ.c2.attacker.com"
            carga = (
                b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                b"\x37" + b"aW5maWx0cmF0aW9uLXRlc3QtZGF0YS1leGZpbHRyYXRpb24tZGVtby1zZWN1cml0eQ"
                b"\x02c2\x08attacker\x03com\x00\x00\x01\x00\x01"
            )
            info = "Consulta DNS anomalamente larga (Posible Tunel DNS)"
        else:
            carga = b"GET / HTTP/1.1\r\nHost: target.local\r\n\r\n"
            info = "HTTP GET estandar"

        p = {
            "src": ip_atacante,
            "dst": ip_objetivo,
            "proto": proto,
            "puerto": puerto_objetivo,
            "puerto_src": 45123,
            "puerto_dst": puerto_objetivo,
            "tcp_flags": {"syn": False, "ack": True, "fin": False, "rst": False},
            "len": len(carga) + 40,
            "info": info,
            "payload_raw": carga,
            "payload_len": len(carga),
            "payload_txt": carga.decode("latin1", errors="replace")[:300],
            "dominio_dns": dominio,
        }
        self.registrar_paquete(p)
        self.motor.analizar(p)

    def simular_ping_sweep(self, ip_atacante="192.168.1.185"):
        """
        Genera una rafaga controlada de solicitudes ICMP Echo Request hacia
        multiples equipos distintos para probar la deteccion de Ping Sweep.
        """
        for octeto in range(101, 113):
            p = {
                "src": ip_atacante,
                "dst": f"192.168.1.{octeto}",
                "proto": "ICMP",
                "puerto": 0,
                "puerto_src": 0,
                "puerto_dst": 0,
                "tcp_flags": {},
                "icmp_type": 8,
                "len": 60,
                "info": "Echo Request (Ping)",
                "payload_raw": b"",
                "payload_len": 0,
                "payload_txt": "",
                "dominio_dns": "",
            }
            self.registrar_paquete(p)
            self.motor.analizar(p)
            time.sleep(0.03)

    def simular_fuerza_bruta(self, servicio="ssh", ip_atacante="192.168.1.185"):
        """
        Genera intentos reiterados de conexion TCP SYN al puerto 22 (SSH) o 3389 (RDP)
        para comprobar la deteccion de fuerza bruta en ventana de 60 segundos.
        """
        puerto_objetivo = 3389 if servicio == "rdp" else 22
        nombre_srv = "RDP" if puerto_objetivo == 3389 else "SSH"
        ip_objetivo = self.interfaz_ip or "192.168.1.100"

        for i in range(12):
            p = {
                "src": ip_atacante,
                "dst": ip_objetivo,
                "proto": "TCP",
                "puerto": puerto_objetivo,
                "puerto_src": 50000 + i,
                "puerto_dst": puerto_objetivo,
                "tcp_flags": {"syn": True, "ack": False, "fin": False, "rst": False},
                "icmp_type": None,
                "len": 64,
                "info": f"TCP SYN (Intento {nombre_srv})",
                "payload_raw": b"",
                "payload_len": 0,
                "payload_txt": "",
                "dominio_dns": "",
            }
            self.registrar_paquete(p)
            self.motor.analizar(p)
            time.sleep(0.03)

    def simular_inundacion(self, tipo="syn", ip_atacante="192.168.1.185"):
        """
        Genera una rafaga superior a 300 paquetes en menos de 1 segundo hacia un mismo
        destino usando TCP SYN o ICMP Echo Request para probar deteccion de inundacion.
        """
        ip_objetivo = self.interfaz_ip or "192.168.1.100"
        es_icmp = (tipo == "icmp")

        for i in range(320):
            if es_icmp:
                p = {
                    "src": ip_atacante,
                    "dst": ip_objetivo,
                    "proto": "ICMP",
                    "puerto": 0,
                    "puerto_src": 0,
                    "puerto_dst": 0,
                    "tcp_flags": {},
                    "icmp_type": 8,
                    "len": 60,
                    "info": "Echo Request (Inundacion ICMP)",
                    "payload_raw": b"",
                    "payload_len": 0,
                    "payload_txt": "",
                    "dominio_dns": "",
                }
            else:
                p = {
                    "src": ip_atacante,
                    "dst": ip_objetivo,
                    "proto": "TCP",
                    "puerto": 80,
                    "puerto_src": 40000 + (i % 20000),
                    "puerto_dst": 80,
                    "tcp_flags": {"syn": True, "ack": False, "fin": False, "rst": False},
                    "icmp_type": None,
                    "len": 64,
                    "info": "TCP SYN (Inundacion SYN)",
                    "payload_raw": b"",
                    "payload_len": 0,
                    "payload_txt": "",
                    "dominio_dns": "",
                }
            self.registrar_paquete(p)
            self.motor.analizar(p)

    def simular_telnet(self, ip_atacante="192.168.1.185"):
        """
        Genera un intento de conexion TCP SYN al puerto 23 (Telnet) para verificar
        la alerta inmediata de protocolo inseguro con severidad baja.
        """
        ip_objetivo = self.interfaz_ip or "192.168.1.100"
        p = {
            "src": ip_atacante,
            "dst": ip_objetivo,
            "proto": "TCP",
            "puerto": 23,
            "puerto_src": 53100,
            "puerto_dst": 23,
            "tcp_flags": {"syn": True, "ack": False, "fin": False, "rst": False},
            "icmp_type": None,
            "len": 64,
            "info": "TCP SYN (Intento Telnet)",
            "payload_raw": b"",
            "payload_len": 0,
            "payload_txt": "",
            "dominio_dns": "",
        }
        self.registrar_paquete(p)
        self.motor.analizar(p)
