/*
  Lógica de interfaz - Consola de gestión NIDS
  Autor:
*/

// Selector abreviado de elementos del DOM
const $ = s => document.querySelector(s);

// Sanitización de texto para prevenir inyecciones HTML en el navegador
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;"
}[c]));

let conectado = false;
let ultimoTotalAlertas = 0;
let sesionAutenticada = false;
let cacheAuditoria = [];
let cacheInterfaces = [];
let fuenteEventosSSE = null;
let temporizadorSondeo = null;

// Descripciones de parámetros para la pestaña de configuración
const AYUDA = {
  ventana_seg: ["Ventana de análisis (s)", "Tiempo de agrupación de tráfico para escaneo de puertos y sondeos."],
  umbral_conexiones: ["Umbral escaneo puertos distintos", "Límite de puertos diferentes (> umbral) sondeados por una IP antes de alertar."],
  ventana_ping_sweep_seg: ["Ventana ping sweep (s)", "Tiempo de agrupación para detectar barridos ICMP Echo Request."],
  umbral_ping_sweep: ["Umbral ping sweep (equipos)", "Cantidad mínima de equipos distintos con ICMP Echo Request para alertar."],
  ventana_fuerza_bruta_seg: ["Ventana fuerza bruta SSH/RDP (s)", "Tiempo de agrupación para intentos de conexión a puertos 22 y 3389."],
  umbral_fuerza_bruta: ["Umbral fuerza bruta SSH/RDP", "Intentos mínimos de conexión a puerto 22 o 3389 antes de alertar."],
  umbral_mismo_puerto: ["Umbral sondeo mismo puerto", "Intentos repetidos hacia otros puertos TCP antes de alertar."],
  umbral_dns: ["Umbral consultas DNS", "Límite de consultas DNS por origen en la ventana antes de alertar."],
  umbral_pps: ["Umbral inundación SYN/ICMP (PPS)", "Paquetes SYN o ICMP por segundo hacia un mismo destino para alertar."],
  enfriamiento_seg: ["Enfriamiento (s)", "Intervalo mínimo entre alertas repetidas del mismo evento."],
  lista_blanca: ["Lista blanca", "Direcciones IP excluidas de la generación de alertas."],
  notificar_severidad_minima: ["Severidad mínima a notificar", "Nivel mínimo requerido (baja, media o alta)."],
  inspeccion_dpi: ["Inspección profunda (DPI)", "Activa el análisis de carga útil (SQLi, XSS, RCE, escáneres). (1: activo, 0: inactivo)"],
  inspeccionar_web: ["Inspección web HTTP", "Supervisa peticiones web en busca de inyecciones y exploits. (1: activo, 0: inactivo)"],
  inspeccionar_dns: ["Inspección DNS y túneles", "Detecta consultas anómalas y posible exfiltración en DNS. (1: activo, 0: inactivo)"],
};

// Despliegue de notificaciones temporales en pantalla
function aviso(texto) {
  const a = $("#aviso");
  if (!a) return;
  a.textContent = texto;
  a.classList.add("ver");
  clearTimeout(a._t);
  a._t = setTimeout(() => a.classList.remove("ver"), 3500);
}

// Conversión de bytes a magnitudes legibles
function bytes(n) {
  const u = ["B", "KB", "MB", "GB"];
  let i = 0;
  while (n >= 1024 && i < 3) {
    n /= 1024;
    i++;
  }
  return (i ? n.toFixed(1) : n) + " " + u[i];
}

// Conversión de segundos a formato de reloj HH:MM:SS
function reloj(s) {
  return [s / 3600 | 0, (s / 60) % 60 | 0, s % 60]
    .map(x => String(x).padStart(2, "0"))
    .join(":");
}

// Comunicación asíncrona con los endpoints de la API Flask
async function api(url, datos) {
  const opciones = datos === undefined
    ? {}
    : {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(datos)
      };
  try {
    const respuesta = await fetch(url, opciones);
    const json = await respuesta.json();
    if (respuesta.status === 401) {
      actualizarUIAuth(false);
      abrirModalLogin(json.mensaje || "Autenticación administrativa requerida.");
    }
    return json;
  } catch (e) {
    return { ok: false, mensaje: "Error de comunicación con el servidor." };
  }
}

// Gestión de autenticación administrativa y modal de inicio de sesión

function setPasswordVisibility(visible) {
  const txtPass = $("#txtPassword");
  const btnToggle = $("#btnTogglePassword");
  if (!txtPass) return;
  txtPass.type = visible ? "text" : "password";
  if (btnToggle) {
    btnToggle.textContent = visible ? "Ocultar" : "Mostrar";
  }
}

function abrirModalLogin(mensajeError) {
  const modal = $("#modalLogin");
  const errBox = $("#msgLoginError");
  if (!modal) return;
  modal.hidden = false;
  if (errBox) {
    if (mensajeError) {
      errBox.textContent = mensajeError;
      errBox.hidden = false;
    } else {
      errBox.hidden = true;
    }
  }
  setPasswordVisibility(false);
  const txtUser = $("#txtUsuario");
  const txtPass = $("#txtPassword");
  if (txtUser) txtUser.value = "";
  if (txtPass) txtPass.value = "";
  setTimeout(() => {
    if (txtUser) {
      txtUser.focus();
    } else if (txtPass) {
      txtPass.focus();
    }
  }, 50);
}

function cerrarModalLogin() {
  const modal = $("#modalLogin");
  if (modal) modal.hidden = true;
  setPasswordVisibility(false);
}

function actualizarUIAuth(autenticado) {
  sesionAutenticada = Boolean(autenticado);
  const btn = $("#btnAuth");
  if (!btn) return;

  if (sesionAutenticada) {
    btn.textContent = "Cerrar Sesión";
    btn.className = "secundario";
  } else {
    btn.textContent = "Iniciar Sesión";
    btn.className = "primario";
  }
}

async function consultarEstadoAuth() {
  const r = await api("/api/auth/estado");
  actualizarUIAuth(r.autenticado);
}

async function iniciarSesion() {
  const usuario = $("#txtUsuario") ? $("#txtUsuario").value.trim() : "";
  const password = $("#txtPassword") ? $("#txtPassword").value.trim() : "";
  const errBox = $("#msgLoginError");

  if (!usuario || !password) {
    if (errBox) {
      errBox.textContent = "Por favor ingresa usuario y contraseña.";
      errBox.hidden = false;
    }
    return;
  }

  const r = await fetch("/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ usuario, password })
  });
  const res = await r.json();

  if (r.ok && res.ok) {
    cerrarModalLogin();
    actualizarUIAuth(true);
    aviso(res.mensaje);
    if ($("#firewall") && $("#firewall").classList.contains("activa")) {
      cargarAuditoriaFirewall();
    }
  } else {
    if (errBox) {
      errBox.textContent = res.mensaje || "Credenciales incorrectas.";
      errBox.hidden = false;
    }
  }
}

async function cerrarSesion() {
  const r = await api("/api/logout", {});
  actualizarUIAuth(false);
  aviso(r.mensaje || "Sesión finalizada.");
}

// Configuración de escuchas para el módulo de autenticación
if ($("#btnAuth")) {
  $("#btnAuth").onclick = () => {
    if (sesionAutenticada) {
      cerrarSesion();
    } else {
      abrirModalLogin();
    }
  };
}

if ($("#btnCancelarLogin")) $("#btnCancelarLogin").onclick = cerrarModalLogin;
if ($("#formLogin")) $("#formLogin").onsubmit = iniciarSesion;
if ($("#btnTogglePassword")) {
  $("#btnTogglePassword").onclick = () => {
    const txtPass = $("#txtPassword");
    if (!txtPass) return;
    const esPassword = txtPass.type === "password";
    setPasswordVisibility(esPassword);
  };
}

// Alternancia entre vistas desde los botones de navegación
document.querySelectorAll("nav button").forEach(boton => {
  boton.onclick = () => {
    document.querySelectorAll("nav button, .vista").forEach(elem => elem.classList.remove("activa"));
    boton.classList.add("activa");
    $("#" + boton.dataset.vista).classList.add("activa");

    if (boton.dataset.vista === "alertas") {
      ultimoTotalAlertas = -1;
      $("#cntAlertas").hidden = true;
      cargarAlertas();
    }
    if (boton.dataset.vista === "puertos") cargarPuertosLocales();
    if (boton.dataset.vista === "firewall") {
      cargarReglasFirewall();
      cargarAuditoriaFirewall();
    }
    if (boton.dataset.vista === "config") cargarConfig();
  };
});

// Obtención del catálogo de tarjetas de red disponibles
async function cargarInterfaces() {
  const lista = await api("/api/interfaces");
  if (!Array.isArray(lista)) return;
  cacheInterfaces = lista;
  $("#selInterfaz").innerHTML = lista.map(i =>
    `<option value="${esc(i.nombre)}" data-ip="${esc(i.ip || "")}">${esc(i.nombre)}${i.ip ? " · " + esc(i.ip) : ""}${i.activa ? "" : " (inactiva)"}</option>`
  ).join("") || "<option>No se encontraron interfaces</option>";
}

if ($("#btnRefrescar")) $("#btnRefrescar").onclick = cargarInterfaces;

// Conexión o desconexión del proceso de captura
if ($("#btnConectar")) {
  $("#btnConectar").onclick = async () => {
    const r = conectado
      ? await api("/api/desconectar", {})
      : await api("/api/conectar", { interfaz: $("#selInterfaz").value });
    aviso(r.mensaje);
    actualizar();
  };
}

// Limpieza de métricas de tráfico acumuladas
if ($("#btnLimpiar")) {
  $("#btnLimpiar").onclick = async () => {
    await api("/api/limpiar", {});
    actualizar();
  };
}

// Trazado de la gráfica temporal de paquetes por segundo
function dibujar(serie) {
  const c = $("#grafica");
  if (!c) return;
  const r = window.devicePixelRatio || 1;
  const w = c.clientWidth || 600;
  const h = c.clientHeight || 150;

  c.width = w * r;
  c.height = h * r;
  const g = c.getContext("2d");
  g.scale(r, r);

  const max = Math.max(10, ...serie) * 1.15;
  const pi = 36, pb = 20;
  const ancho = w - pi - 8;
  const alto = h - pb - 8;

  g.font = "11px -apple-system, BlinkMacSystemFont, 'Segoe UI', Inter, sans-serif";
  g.fillStyle = "#64748b";

  for (let i = 0; i <= 4; i++) {
    const y = 8 + (alto * i) / 4;
    g.beginPath();
    g.setLineDash(i === 4 ? [] : [3, 3]);
    g.strokeStyle = i === 4 ? "#cbd5e1" : "#eef2f6";
    g.moveTo(pi, y);
    g.lineTo(w - 8, y);
    g.stroke();
    g.setLineDash([]);
    g.fillText(Math.round(max * (1 - i / 4)), 2, y + 4);
  }

  g.fillText("-60 s", pi, h - 4);
  g.fillText("ahora", w - 40, h - 4);

  const x = i => pi + (ancho * i) / (serie.length - 1);
  const y = v => 8 + alto * (1 - v / max);

  const grad = g.createLinearGradient(0, 8, 0, 8 + alto);
  grad.addColorStop(0, "rgba(122, 28, 61, 0.2)");
  grad.addColorStop(1, "rgba(122, 28, 61, 0.00)");

  g.beginPath();
  serie.forEach((v, i) => (i ? g.lineTo(x(i), y(v)) : g.moveTo(x(i), y(v))));
  g.lineTo(x(serie.length - 1), 8 + alto);
  g.lineTo(pi, 8 + alto);
  g.fillStyle = grad;
  g.fill();

  g.beginPath();
  serie.forEach((v, i) => (i ? g.lineTo(x(i), y(v)) : g.moveTo(x(i), y(v))));
  g.strokeStyle = "#7a1c3d";
  g.lineWidth = 2.2;
  g.lineJoin = "round";
  g.lineCap = "round";
  g.stroke();
}

// Representación en barras porcentuales de protocolos e IPs
function barras(obj, contenedor, mono) {
  const pares = Object.entries(obj);
  const total = pares.reduce((s, [, n]) => s + n, 0);

  $(contenedor).innerHTML = pares.length
    ? pares.map(([k, n]) => {
        const pct = total > 0 ? (n / total * 100).toFixed(1) : "0.0";
        return `<div class="barra">
          <span class="${mono ? "mono" : ""}">${esc(k)}</span>
          <div><i style="width:${pct}%"></i></div>
          <em>${n}</em>
        </div>`;
      }).join("")
    : '<div class="vacio">Sin datos</div>';
}

// Estructura visual para cada registro de alerta (Tarjeta de Incidente SOC)
function tarjetaIncidente(a) {
  const puedeBloquear = a.src && a.src !== "127.0.0.1" && a.src !== "0.0.0.0";
  const btnAccionEstado = (a.estado === "Nueva" || !a.estado)
    ? `<button class="secundario btn-sm" onclick="marcarAlerta(${a.id || 0})">Marcar revisada</button>`
    : `<span class="badge-revisada">${esc(a.estado)}</span>`;
  const btnBloqueo = puedeBloquear
    ? `<button class="primario btn-sm" onclick="accionBloquearIp('${esc(a.src)}')">Bloquear IP</button>`
    : "";

  const fechaFormateada = a.fecha || a.hora || "";
  const tienePuerto = a.puerto && a.puerto !== "-" && a.puerto !== "" && a.puerto !== 0;

  return `<div class="incidente-card ${esc(a.severidad || 'baja')}">
    <div class="incidente-franja"></div>
    <div class="incidente-contenido">
      <div class="incidente-cabecera">
        <div class="incidente-tags">
          ${a.id ? `<span class="incidente-id mono">#${a.id}</span>` : ""}
          <span class="sev ${esc(a.severidad || 'baja')}">${esc(a.severidad || 'baja')}</span>
          <span class="badge-metodo">${esc(a.metodo || 'Anomalía')}</span>
          <b class="incidente-tipo">${esc(a.tipo || 'Alerta')}</b>
        </div>
        <div class="incidente-meta-der">
          <span class="incidente-fecha mono">${esc(fechaFormateada)}</span>
          <span class="badge-estado ${a.estado === 'Nueva' || !a.estado ? 'estado-nueva' : 'estado-revisada'}">${esc(a.estado || 'Nueva')}</span>
        </div>
      </div>
      <div class="incidente-desc">${esc(a.descripcion || '')}</div>
      <div class="incidente-pie">
        <div class="incidente-ruta-bloque">
          <span class="ruta-rotulo">Flujo</span>
          <span class="flujo-ip mono">${esc(a.src || '-')}</span>
          <span class="flujo-flecha">&rarr;</span>
          <span class="flujo-ip mono">${esc(a.dst || '-')}</span>
          ${tienePuerto ? `<span class="flujo-pto mono">:${esc(a.puerto)}</span>` : ""}
        </div>
        <div class="incidente-acciones">
          ${btnAccionEstado}
          ${btnBloqueo}
        </div>
      </div>
    </div>
  </div>`;
}

// Acción de bloqueo de IP atacante en el Firewall de Windows
async function accionBloquearIp(ip) {
  if (!confirm(`¿Confirmas el bloqueo de la IP atacante ${ip} en el Firewall de Windows?`)) return;
  const r = await api("/api/firewall/bloquear_ip", { ip });
  aviso(r.mensaje);
  if ($("#firewall") && $("#firewall").classList.contains("activa")) {
    cargarReglasFirewall();
    cargarAuditoriaFirewall();
  }
}

// Actualización reactiva de la interfaz con los datos del estado general
function procesarEstadoSistema(e) {
  if (!e || typeof e !== "object") return;

  conectado = Boolean(e.conectado);

  const grupoSel = $("#grupoSelectorRed");
  const badgeMon = $("#badgeMonitoreo");
  const txtMon = $("#txtMonitoreo");
  const btnCon = $("#btnConectar");

  // Si está conectado, ocultar el selector y mostrar el badge de monitoreo con la IP
  if (conectado) {
    if (grupoSel) grupoSel.hidden = true;
    if (badgeMon) {
      badgeMon.hidden = false;
      const ipDetectada = e.ip_interfaz || (cacheInterfaces.find(i => i.nombre === e.interfaz)?.ip) || "";
      const ipHtml = ipDetectada ? ` · <span class="badge-ip mono">${esc(ipDetectada)}</span>` : "";
      if (txtMon) txtMon.innerHTML = `Monitoreando <b>${esc(e.interfaz)}</b>${ipHtml}`;
    }
    if (btnCon) {
      btnCon.textContent = "Desconectar";
      btnCon.className = "peligro";
    }
  } else {
    // Si está desconectado, ocultar completamente el badge y mostrar el selector de red
    if (grupoSel) grupoSel.hidden = false;
    if (badgeMon) badgeMon.hidden = true;
    if (btnCon) {
      btnCon.textContent = "Conectar";
      btnCon.className = "exito";
    }
  }

  const indicadorStream = $("#pastillaStream");
  if (indicadorStream) {
    const esSSE = e.modo_stream === "SSE" || (fuenteEventosSSE && fuenteEventosSSE.readyState === 1);
    indicadorStream.textContent = esSSE ? "SSE Activo" : "Sondeo HTTP";
    indicadorStream.classList.toggle("sse", esSSE);
  }

  $("#kPaq").textContent = (e.paquetes || 0).toLocaleString("es-MX");
  $("#kBytes").textContent = bytes(e.bytes || 0);
  $("#kPps").textContent = e.pps && e.pps.length ? e.pps[e.pps.length - 1] : 0;
  $("#kAlta").textContent = e.por_severidad ? e.por_severidad.alta : 0;
  $("#kMedBaja").textContent = e.por_severidad ? `${e.por_severidad.media} / ${e.por_severidad.baja}` : "0 / 0";
  $("#kTiempo").textContent = reloj(e.duracion || 0);

  if (e.pps) dibujar(e.pps);
  if (e.protocolos) barras(e.protocolos, "#protocolos");
  if (e.origenes) barras(Object.fromEntries(e.origenes.map(o => [o.ip, o.n])), "#origenes", true);

  $("#tbTrafico").innerHTML = (e.paquetes_recientes && e.paquetes_recientes.length)
    ? e.paquetes_recientes.map(p => {
        const protoLimpio = String(p.proto || "OTRO").toLowerCase();
        const tienePuerto = p.puerto && p.puerto !== "-" && p.puerto !== "";
        return `<div class="flujo-fila">
          <div class="flujo-meta">
            <span class="badge-proto proto-${esc(protoLimpio)}">${esc(p.proto)}</span>
            <span class="flujo-hora mono">${esc(p.hora)}</span>
          </div>
          <div class="flujo-cuerpo">
            <div class="flujo-ruta">
              <span class="flujo-ip mono">${esc(p.src)}</span>
              <span class="flujo-flecha">→</span>
              <span class="flujo-ip mono">${esc(p.dst)}</span>
              ${tienePuerto ? `<span class="flujo-pto mono">:${esc(p.puerto)}</span>` : ""}
            </div>
            <div class="flujo-info" title="${esc(p.info)}">${esc(p.info)}</div>
          </div>
          <div class="flujo-datos">
            <span class="flujo-len mono">${esc(p.len)}</span>
          </div>
        </div>`;
      }).join("")
    : `<div class="vacio">${conectado ? "Esperando paquetes del motor…" : "Conecta una interfaz para ver el tráfico"}</div>`;

  if (ultimoTotalAlertas === -1) ultimoTotalAlertas = e.total_alertas;
  const nuevas = (e.total_alertas || 0) - ultimoTotalAlertas;
  if ($("#alertas").classList.contains("activa")) {
    if (nuevas > 0) {
      cargarAlertas();
    }
    ultimoTotalAlertas = e.total_alertas;
  } else if (nuevas > 0) {
    $("#cntAlertas").hidden = false;
    $("#cntAlertas").textContent = nuevas;
  }
}

// Sondeo HTTP como mecanismo de consulta puntual o de respaldo
async function actualizar() {
  try {
    const e = await api("/api/estado");
    if (e && e.ok !== false) {
      procesarEstadoSistema(e);
    }
  } catch (err) {
    // Falla controlada sin interrupción de la interfaz
  }
}

// Sincronización continua de telemetría mediante Server-Sent Events (SSE)
function iniciarTransmisionSSE() {
  if (typeof window.EventSource === "undefined") {
    iniciarSondeoFallback();
    return;
  }

  try {
    fuenteEventosSSE = new EventSource("/api/stream/estado");

    fuenteEventosSSE.onopen = () => {
      if (temporizadorSondeo) {
        clearInterval(temporizadorSondeo);
        temporizadorSondeo = null;
      }
      const indicadorStream = $("#pastillaStream");
      if (indicadorStream) {
        indicadorStream.textContent = "SSE Activo";
        indicadorStream.classList.add("sse");
      }
    };

    fuenteEventosSSE.onmessage = evento => {
      try {
        const datos = JSON.parse(evento.data);
        procesarEstadoSistema(datos);
      } catch (err) {
        console.error("Error al decodificar flujo SSE:", err);
      }
    };

    fuenteEventosSSE.onerror = () => {
      if (fuenteEventosSSE) {
        fuenteEventosSSE.close();
        fuenteEventosSSE = null;
      }
      iniciarSondeoFallback();
      setTimeout(iniciarTransmisionSSE, 10000);
    };
  } catch (err) {
    iniciarSondeoFallback();
  }
}

function iniciarSondeoFallback() {
  const indicadorStream = $("#pastillaStream");
  if (indicadorStream) {
    indicadorStream.textContent = "Sondeo HTTP";
    indicadorStream.classList.remove("sse");
  }
  if (!temporizadorSondeo) {
    temporizadorSondeo = setInterval(actualizar, 1000);
  }
}

// Carga y renderizado unificado de incidentes y alertas
async function cargarAlertas() {
  const fSev = $("#fSevAlertas") ? $("#fSevAlertas").value : "";
  const fMetodo = $("#fMetodoAlertas") ? $("#fMetodoAlertas").value : "";
  const fEstado = $("#fEstadoAlertas") ? $("#fEstadoAlertas").value : "";
  const fTexto = $("#fTextoAlertas") ? $("#fTextoAlertas").value.trim() : "";

  const q = new URLSearchParams();
  if (fSev) q.set("severidad", fSev);
  if (fMetodo) q.set("metodo", fMetodo);
  if (fEstado) q.set("estado", fEstado);
  if (fTexto) q.set("q", fTexto);

  const filas = await api("/api/alertas?" + q.toString());
  if (!Array.isArray(filas)) return;

  const contenedor = $("#listaAlertas");
  if (!contenedor) return;

  contenedor.innerHTML = filas.length
    ? filas.map(tarjetaIncidente).join("")
    : '<div class="vacio">No hay incidentes ni alertas registradas con los criterios seleccionados.</div>';
}

// Cambio de estado de una alerta a revisada
async function marcarAlerta(id) {
  if (!id) return;
  await api("/api/alertas/" + id, { estado: "Revisada" });
  cargarAlertas();
  actualizar();
}

// Escuchas para filtrado y acciones de la vista unificada de alertas
if ($("#fSevAlertas")) $("#fSevAlertas").onchange = cargarAlertas;
if ($("#fMetodoAlertas")) $("#fMetodoAlertas").onchange = cargarAlertas;
if ($("#fEstadoAlertas")) $("#fEstadoAlertas").onchange = cargarAlertas;

let tDebounceAlertas = null;
if ($("#fTextoAlertas")) {
  $("#fTextoAlertas").oninput = () => {
    clearTimeout(tDebounceAlertas);
    tDebounceAlertas = setTimeout(cargarAlertas, 250);
  };
  $("#fTextoAlertas").onkeydown = e => {
    if (e.key === "Enter") {
      clearTimeout(tDebounceAlertas);
      cargarAlertas();
    }
  };
}

if ($("#btnExportarAlertas")) {
  $("#btnExportarAlertas").onclick = () => {
    const fSev = $("#fSevAlertas") ? $("#fSevAlertas").value : "";
    const fMetodo = $("#fMetodoAlertas") ? $("#fMetodoAlertas").value : "";
    const fEstado = $("#fEstadoAlertas") ? $("#fEstadoAlertas").value : "";
    const fTexto = $("#fTextoAlertas") ? $("#fTextoAlertas").value.trim() : "";
    const q = new URLSearchParams();
    if (fSev) q.set("severidad", fSev);
    if (fMetodo) q.set("metodo", fMetodo);
    if (fEstado) q.set("estado", fEstado);
    if (fTexto) q.set("q", fTexto);
    window.location.href = "/api/alertas.csv?" + q.toString();
  };
}

if ($("#btnLimpiarAlertas")) {
  $("#btnLimpiarAlertas").onclick = async () => {
    if (!confirm("¿Deseas vaciar permanentemente todo el historial de alertas e incidentes?")) return;
    const r = await api("/api/alertas/limpiar", {});
    aviso(r.mensaje || "Historial de alertas despejado.");
    cargarAlertas();
    actualizar();
  };
}

if ($("#btnMarcarTodasAlertas")) {
  $("#btnMarcarTodasAlertas").onclick = async () => {
    const r = await api("/api/alertas/marcar_todas", {});
    aviso(r.mensaje || "Todas las alertas pendientes fueron marcadas como revisadas.");
    cargarAlertas();
    actualizar();
  };
}

// Consulta periódica de telemetría y salud del host (CPU, RAM, Disco)
async function cargarTelemetriaHost() {
  const t = await api("/api/hids/telemetria");
  if (!t || !t.ok) return;

  if ($("#kHostCpu")) $("#kHostCpu").textContent = `${t.cpu_porcentaje} %`;
  if ($("#kHostNucleos")) $("#kHostNucleos").textContent = `${t.cpu_nucleos} núcleos lógicos`;
  if ($("#kHostRam")) $("#kHostRam").textContent = `${t.memoria_porcentaje} %`;
  if ($("#kHostRamMb")) $("#kHostRamMb").textContent = `${t.memoria_usada_mb} / ${t.memoria_total_mb} MB`;
  if ($("#kHostDisco")) $("#kHostDisco").textContent = `${t.disco_porcentaje} %`;
  if ($("#kHostDiscoGb")) $("#kHostDiscoGb").textContent = `${t.disco_libre_gb} GB libres`;
  if ($("#kHostProcesos")) $("#kHostProcesos").textContent = t.procesos_totales;
}

// Consulta de puertos locales y procesos asociados (Host IDS)
let cachePuertosLocales = [];

async function cargarPuertosLocales() {
  cargarTelemetriaHost();
  $("#tbPuertos").innerHTML = '<tr><td colspan="8" class="vacio">Consultando puertos en el equipo...</td></tr>';
  try {
    cachePuertosLocales = await api("/api/hids/puertos");
    renderizarTablaPuertos();
  } catch {
    $("#tbPuertos").innerHTML = '<tr><td colspan="8" class="vacio">Error al consultar puertos locales.</td></tr>';
  }
}

function renderizarTablaPuertos() {
  const fProto = $("#fProtoPuerto") ? $("#fProtoPuerto").value : "";
  const fTexto = $("#fTextoPuerto") ? $("#fTextoPuerto").value.toLowerCase().trim() : "";

  const filtrados = (cachePuertosLocales || []).filter(p => {
    const coincideProto = !fProto || p.protocolo === fProto;
    const textoCompleto = `${p.puerto} ${p.proceso} ${p.servicio} ${p.descripcion} ${p.ruta_ejecutable}`.toLowerCase();
    const coincideTexto = !fTexto || textoCompleto.includes(fTexto);
    return coincideProto && coincideTexto;
  });

  $("#tbPuertos").innerHTML = filtrados.length
    ? filtrados.map(p => `
        <tr>
          <td><span class="sev ${p.protocolo === "TCP" ? "media" : "baja"}">${esc(p.protocolo)}</span></td>
          <td class="mono"><b>${p.puerto}</b></td>
          <td><small>${esc(p.rango)}</small></td>
          <td class="mono">${esc(p.proceso)}</td>
          <td class="mono">${p.pid || "-"}</td>
          <td><b>${esc(p.servicio)}</b><br><small style="color:var(--tenue)">${esc(p.descripcion)}</small></td>
          <td class="mono" title="${esc(p.ruta_ejecutable)}" style="max-width:280px; overflow:hidden; text-overflow:ellipsis;">
            ${esc(p.ruta_ejecutable)}
          </td>
          <td>
            <button class="primario btn-sm" onclick="accionBloquearPuerto(${p.puerto}, '${esc(p.protocolo)}')">Bloquear</button>
          </td>
        </tr>
      `).join("")
    : '<tr><td colspan="8" class="vacio">No se encontraron puertos con los criterios indicados.</td></tr>';
}

async function accionBloquearPuerto(puerto, protocolo) {
  if (!confirm(`¿Confirmas el bloqueo del puerto ${puerto} (${protocolo}) en el Firewall?`)) return;
  const r = await api("/api/firewall/bloquear_puerto", { puerto, protocolo });
  aviso(r.mensaje);
  if ($("#firewall") && $("#firewall").classList.contains("activa")) {
    cargarReglasFirewall();
    cargarAuditoriaFirewall();
  }
}

if ($("#btnRefrescarPuertos")) $("#btnRefrescarPuertos").onclick = cargarPuertosLocales;
if ($("#fProtoPuerto")) $("#fProtoPuerto").onchange = renderizarTablaPuertos;
if ($("#fTextoPuerto")) $("#fTextoPuerto").oninput = renderizarTablaPuertos;

// Demostración de amenazas de prueba para verificación de reglas NIDS y DPI
function abrirModalSimulacion() {
  const modal = $("#modalSimulacion");
  if (modal) modal.hidden = false;
}

function cerrarModalSimulacion() {
  const modal = $("#modalSimulacion");
  if (modal) modal.hidden = true;
}

if ($("#btnProbarDeteccion")) {
  $("#btnProbarDeteccion").onclick = () => {
    abrirModalSimulacion();
  };
}

if ($("#btnCancelarSimulacion")) {
  $("#btnCancelarSimulacion").onclick = cerrarModalSimulacion;
}

if ($("#formSimulacion")) {
  $("#formSimulacion").onsubmit = async () => {
    const tipo = $("#selTipoAtaque") ? $("#selTipoAtaque").value : "escaneo";
    const ip = ($("#txtIpSimulada") ? $("#txtIpSimulada").value.trim() : "") || "192.168.1.185";
    cerrarModalSimulacion();
    aviso("Ejecutando simulación de amenaza...");
    const r = await api("/api/simular_ataque", { tipo, ip });
    aviso(r.mensaje || "Ataque de prueba enviado.");
    actualizar();
  };
}

// Gestión de reglas de mitigación en Firewall y bitácora de auditoría

async function cargarReglasFirewall() {
  const tb = $("#tbReglasFirewall");
  if (!tb) return;
  tb.innerHTML = '<tr><td colspan="7" class="vacio">Consultando reglas del Firewall de Windows...</td></tr>';

  const reglas = await api("/api/firewall/reglas");
  if (!Array.isArray(reglas)) {
    tb.innerHTML = '<tr><td colspan="7" class="vacio">Error al consultar las reglas del firewall.</td></tr>';
    return;
  }

  if (reglas.length === 0) {
    tb.innerHTML = '<tr><td colspan="7" class="vacio">No existen reglas activas creadas por el sistema NIDS.</td></tr>';
    return;
  }

  tb.innerHTML = reglas.map(r => {
    if (r.error) {
      return `<tr><td colspan="7" class="vacio">${esc(r.error)}</td></tr>`;
    }
    const esReglaPuerto = r.nombre.includes("BLOCK_PORT_");
    const esReglaIp = r.nombre.includes("BLOCK_IP_");
    let botonRetiro = "";

    if (esReglaPuerto) {
      const partes = r.nombre.replace("NIDS_RULE_BLOCK_PORT_", "").split("_");
      const pto = partes[0];
      const proto = partes[1] || "TCP";
      botonRetiro = `<button class="primario btn-sm" onclick="accionDesbloquearPuertoDirecto(${pto}, '${esc(proto)}')">Retirar Regla</button>`;
    } else if (esReglaIp) {
      const ip = r.nombre.replace("NIDS_RULE_BLOCK_IP_", "").replace(/_/g, ".");
      botonRetiro = `<button class="primario btn-sm" onclick="accionDesbloquearIpDirecto('${esc(ip)}')">Retirar Regla</button>`;
    }

    return `<tr>
      <td class="mono"><b>${esc(r.nombre)}</b></td>
      <td><span class="sev alta">${esc(r.accion)}</span></td>
      <td>${esc(r.direccion)}</td>
      <td><span class="sev ${r.protocolo === "TCP" ? "media" : "baja"}">${esc(r.protocolo)}</span></td>
      <td class="mono">${esc(r.puerto_local)}</td>
      <td class="mono">${esc(r.ip_remota)}</td>
      <td>${botonRetiro}</td>
    </tr>`;
  }).join("");
}

async function accionDesbloquearPuertoDirecto(puerto, protocolo) {
  if (!confirm(`¿Confirmas el retiro del bloqueo para el puerto ${puerto} (${protocolo})?`)) return;
  const r = await api("/api/firewall/desbloquear_puerto", { puerto, protocolo });
  aviso(r.mensaje);
  cargarReglasFirewall();
  cargarAuditoriaFirewall();
}

async function accionDesbloquearIpDirecto(ip) {
  if (!confirm(`¿Confirmas el retiro del bloqueo para la dirección IP ${ip}?`)) return;
  const r = await api("/api/firewall/desbloquear_ip", { ip });
  aviso(r.mensaje);
  cargarReglasFirewall();
  cargarAuditoriaFirewall();
}

async function cargarAuditoriaFirewall() {
  const tb = $("#tbAuditoria");
  if (!tb) return;
  try {
    const params = new URLSearchParams();
    const fAccion = $("#fAccionAuditoria") ? $("#fAccionAuditoria").value : "";
    const fEstado = $("#fEstadoAuditoria") ? $("#fEstadoAuditoria").value : "";
    const fTexto = $("#fTextoAuditoria") ? $("#fTextoAuditoria").value.trim() : "";
    if (fAccion) params.set("accion", fAccion);
    if (fEstado) params.set("estado", fEstado);
    if (fTexto) params.set("q", fTexto);

    const queryStr = params.toString() ? "?" + params.toString() : "";
    cacheAuditoria = await api("/api/firewall/auditoria" + queryStr);
    renderizarTablaAuditoria();
  } catch {
    tb.innerHTML = '<tr><td colspan="11" class="vacio">Error al obtener registros de auditoría.</td></tr>';
  }
}

function renderizarTablaAuditoria() {
  const tb = $("#tbAuditoria");
  if (!tb) return;
  const fAccion = $("#fAccionAuditoria") ? $("#fAccionAuditoria").value : "";
  const fEstado = $("#fEstadoAuditoria") ? $("#fEstadoAuditoria").value : "";
  const fTexto = $("#fTextoAuditoria") ? $("#fTextoAuditoria").value.toLowerCase().trim() : "";

  const filtrados = (cacheAuditoria || []).filter(item => {
    const coincideAccion = !fAccion || item.accion === fAccion;
    const coincideEstado = !fEstado || item.estado === fEstado;
    const cadena = `${item.objetivo} ${item.solicitado_por} ${item.retirado_por || ""} ${item.detalle} ${item.estado}`.toLowerCase();
    const coincideTexto = !fTexto || cadena.includes(fTexto);
    return coincideAccion && coincideEstado && coincideTexto;
  });

  if (!filtrados.length) {
    tb.innerHTML = '<tr><td colspan="11" class="vacio">No hay eventos en la bitácora de auditoría con los criterios seleccionados.</td></tr>';
    return;
  }

  tb.innerHTML = filtrados.map(ev => {
    const claseAccion = ev.accion === "BLOQUEO" ? "badge-bloqueo" : "badge-desbloqueo";
    const claseEstado = ev.estado === "ACTIVO"
      ? "badge-activo"
      : (ev.estado === "RETIRADO" ? "badge-retirado" : "badge-fallido");

    return `<tr>
      <td class="mono">${ev.id}</td>
      <td><span class="badge-accion ${claseAccion}">${esc(ev.accion)}</span></td>
      <td>${esc(ev.tipo)}</td>
      <td class="mono"><b>${esc(ev.objetivo)}</b></td>
      <td><b>${esc(ev.solicitado_por)}</b></td>
      <td class="mono">${esc(ev.ip_origen)}</td>
      <td class="mono">${esc(ev.fecha_aplicacion || "-")}</td>
      <td class="mono">${esc(ev.fecha_retiro || "-")}</td>
      <td>${esc(ev.retirado_por || "-")}</td>
      <td><span class="badge-estado ${claseEstado}">${esc(ev.estado)}</span></td>
      <td style="max-width:250px; overflow:hidden; text-overflow:ellipsis;" title="${esc(ev.detalle)}">${esc(ev.detalle)}</td>
    </tr>`;
  }).join("");
}

if ($("#btnRefrescarReglas")) $("#btnRefrescarReglas").onclick = cargarReglasFirewall;
if ($("#btnRefrescarAuditoria")) $("#btnRefrescarAuditoria").onclick = cargarAuditoriaFirewall;
if ($("#fAccionAuditoria")) $("#fAccionAuditoria").onchange = cargarAuditoriaFirewall;
if ($("#fEstadoAuditoria")) $("#fEstadoAuditoria").onchange = cargarAuditoriaFirewall;
if ($("#fTextoAuditoria")) {
  $("#fTextoAuditoria").oninput = renderizarTablaAuditoria;
  $("#fTextoAuditoria").onkeydown = e => {
    if (e.key === "Enter") cargarAuditoriaFirewall();
  };
}

if ($("#btnExportarAuditoria")) {
  $("#btnExportarAuditoria").onclick = () => {
    const params = new URLSearchParams();
    const fAccion = $("#fAccionAuditoria") ? $("#fAccionAuditoria").value : "";
    const fEstado = $("#fEstadoAuditoria") ? $("#fEstadoAuditoria").value : "";
    const fTexto = $("#fTextoAuditoria") ? $("#fTextoAuditoria").value.trim() : "";
    if (fAccion) params.set("accion", fAccion);
    if (fEstado) params.set("estado", fEstado);
    if (fTexto) params.set("q", fTexto);
    const qs = params.toString() ? "?" + params.toString() : "";
    window.location.href = "/api/firewall/auditoria.csv" + qs;
  };
}

if ($("#btnLimpiarAuditoria")) {
  $("#btnLimpiarAuditoria").onclick = async () => {
    if (!confirm("¿Deseas vaciar permanentemente todo el historial de auditoría del Firewall en la base de datos?")) return;
    const r = await api("/api/firewall/auditoria/limpiar", {});
    aviso(r.mensaje || "Historial de auditoría vaciado.");
    cargarAuditoriaFirewall();
  };
}

// Generación dinámica del formulario de parámetros
async function cargarConfig() {
  const c = await api("/api/config");
  if (!c || c.ok === false) return;
  $("#formConfig").innerHTML = Object.entries(c).map(([k, v]) => {
    const [titulo, ayuda] = AYUDA[k] || [k, ""];
    const control = k === "notificar_severidad_minima"
      ? `<select id="c_${k}" data-k="${k}">${["baja", "media", "alta"].map(o => `<option ${o === v ? "selected" : ""}>${o}</option>`).join("")}</select>`
      : `<input id="c_${k}" data-k="${k}" type="${typeof v === "number" ? "number" : "text"}" value="${esc(v)}">`;
    return `<div class="campo"><label for="c_${k}">${esc(titulo)}</label>${control}<small>${esc(ayuda)}</small></div>`;
  }).join("");
}

// Envío de la configuración actualizada al servidor
if ($("#btnGuardar")) {
  $("#btnGuardar").onclick = async () => {
    const datos = {};
    document.querySelectorAll("#formConfig [data-k]").forEach(i => {
      datos[i.dataset.k] = i.type === "number" ? Number(i.value) : i.value;
    });
    const r = await api("/api/config", datos);
    aviso(r.ok ? "Configuración guardada" : (r.mensaje || "No se pudo guardar"));
  };
}

// Enlace de redimensionamiento e inicialización general
window.onresize = () => actualizar();

consultarEstadoAuth();
cargarInterfaces();
actualizar();
cargarAlertas();
iniciarTransmisionSSE();
