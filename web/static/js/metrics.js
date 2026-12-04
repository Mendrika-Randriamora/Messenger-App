const $ = (id) => document.getElementById(id);
const identityKey = "pm.identityToken";
const stats = { rxFrames: 0, txFrames: 0, rxBytes: 0, txBytes: 0, rxWindow: 0, txWindow: 0, rtt: null, started: 0, users: null };
const encoder = new TextEncoder();
const bytes = (value) => {
    try { return encoder.encode(JSON.stringify(value) ?? "null").length; }
    catch (_) { return 0; }
};
const fmtBytes = (n) => n < 1024 ? `${n} o` : n < 1048576 ? `${(n/1024).toFixed(1)} Ko` : `${(n/1048576).toFixed(2)} Mo`;
function log(message) {
    const line = document.createElement("div");
    line.textContent = `${new Date().toLocaleTimeString()}  ${message}`;
    $("log").prepend(line);
    while ($("log").children.length > 80) $("log").lastElementChild.remove();
}
function state(value) {
    $("status").textContent = value;
    $("status-dot").classList.toggle("online", value === "Connecté");
}
function duration(ms) {
    const s = Math.floor(ms / 1000);
    return `${String(Math.floor(s/3600)).padStart(2,"0")}:${String(Math.floor(s%3600/60)).padStart(2,"0")}:${String(s%60).padStart(2,"0")}`;
}
async function start() {
    if (!window.io) { state("Socket.IO indisponible"); return; }
    let session;
    try {
        const response = await fetch("/api/session/current", { credentials: "same-origin", headers: {Accept:"application/json"} });
        if (!response.ok) throw new Error("Session invalide");
        session = await response.json();
    } catch (error) {
        state("Session non authentifiée");
        log("Impossible de charger la session : " + error.message);
        return;
    }
    const socket = window.io({
        auth: { identity_token: localStorage.getItem(identityKey), capabilities: ["websocket","http"] },
        withCredentials: true, reconnection: true, reconnectionAttempts: Infinity,
        reconnectionDelay: 800, reconnectionDelayMax: 5000, timeout: 12000,
        transports: ["websocket", "polling"]
    });
    const originalEmit = socket.emit.bind(socket);
    socket.emit = function(event, ...args) {
        if (!["metrics:ping", "message:ack"].includes(event)) {
            const size = bytes({event, data:args});
            stats.txFrames++; stats.txBytes += size; stats.txWindow += size;
        }
        return originalEmit(event, ...args);
    };
    socket.onAny((event, ...args) => {
        if (event === "metrics:pong") return;
        const size = bytes({event, data:args});
        stats.rxFrames++; stats.rxBytes += size; stats.rxWindow += size;
        if (event === "session:ready" && args[0]) {
            stats.users = (args[0].users || []).length;
            $("users").textContent = stats.users;
        } else if (event === "user:joined") {
            stats.users = (stats.users ?? 0) + 1; $("users").textContent = stats.users;
        } else if (event === "user:left") {
            stats.users = Math.max(0, (stats.users ?? 1) - 1); $("users").textContent = stats.users;
        }
    });
    socket.on("connect", () => {
        state("Connecté"); stats.started = Date.now();
        log("Connexion établie · " + socket.io.engine.transport.name);
        $("transport").textContent = socket.io.engine.transport.name.toUpperCase();
        $("transport-detail").textContent = "Socket.IO / " + socket.io.engine.transport.name;
    });
    socket.on("disconnect", reason => { state("Déconnecté"); log("Déconnexion : " + reason); });
    socket.on("connect_error", error => { state("Reconnexion…"); log("Erreur : " + error.message); });
    socket.io.on("reconnect_attempt", () => state("Reconnexion…"));
    socket.io.engine?.on("upgrade", transport => {
        $("transport").textContent = transport.name.toUpperCase();
        $("transport-detail").textContent = "Transport mis à niveau";
        log("Transport mis à niveau : " + transport.name);
    });
    const engine = () => socket.io.engine;
    const pendingPings = new Map();
    socket.on("metrics:pong", payload => {
        const sentAt = pendingPings.get(payload && payload.id);
        if (sentAt !== undefined) {
            stats.rtt = performance.now() - sentAt;
            $("rtt").innerHTML = `${stats.rtt.toFixed(1)} <span class="metric-unit">ms</span>`;
            pendingPings.delete(payload.id);
        }
    });
    let pingSequence = 0;
    setInterval(() => {
        if (!socket.connected) return;
        const id = String(++pingSequence);
        pendingPings.set(id, performance.now());
        socket.emit("metrics:ping", {id});
        if (pendingPings.size > 5) pendingPings.delete(pendingPings.keys().next().value);
    }, 3000);
    socket.on("connect", () => {
        const e = engine();
        if (e?.transport?.name) {
            $("transport").textContent = e.transport.name.toUpperCase();
            e.on("upgrade", t => { $("transport").textContent = t.name.toUpperCase(); log("Transport : " + t.name); });
        }
    });
    setInterval(() => {
        $("rx-frames").textContent = stats.rxFrames.toLocaleString();
        $("tx-frames").textContent = stats.txFrames.toLocaleString();
        $("rx-bytes").textContent = fmtBytes(stats.rxBytes);
        $("tx-bytes").textContent = fmtBytes(stats.txBytes);
        $("rx-rate").innerHTML = `${(stats.rxWindow/1024).toFixed(2)} <span class="metric-unit">Ko/s</span>`;
        $("tx-rate").innerHTML = `${(stats.txWindow/1024).toFixed(2)} <span class="metric-unit">Ko/s</span>`;
        stats.rxWindow = 0; stats.txWindow = 0;
        if (stats.started) $("uptime").textContent = duration(Date.now() - stats.started);
        const e = engine();
        if (e?.transport?.name) $("transport").textContent = e.transport.name.toUpperCase();
    }, 1000);
}
$("clear-log").addEventListener("click", () => $("log").replaceChildren());
start();
