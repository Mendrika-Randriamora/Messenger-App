/* Login screen: session creation, LAN discovery, server switching. */
(function () {
    "use strict";

    var IDENTITY_KEY = "pm.identityToken";

    var form = document.getElementById("login-form");
    var usernameInput = document.getElementById("username");
    var serverInput = document.getElementById("server-address");
    var connectButton = document.getElementById("connect-button");
    var discoverButton = document.getElementById("discover-button");
    var statusLine = document.getElementById("login-status");
    var discoveryResults = document.getElementById("discovery-results");
    var discoveredServers = document.getElementById("discovered-servers");

    function setStatus(message, tone) {
        if (!statusLine) {
            return;
        }
        statusLine.textContent = message || "";
        if (tone) {
            statusLine.setAttribute("data-tone", tone);
        } else {
            statusLine.removeAttribute("data-tone");
        }
    }

    function readIdentityToken() {
        try {
            return window.localStorage.getItem(IDENTITY_KEY) || null;
        } catch (error) {
            return null;
        }
    }

    function storeIdentityToken(token) {
        try {
            if (token) {
                window.localStorage.setItem(IDENTITY_KEY, token);
            }
        } catch (error) {
            /* Storage can be disabled; the session still works for this tab. */
        }
    }

    function currentHost() {
        return window.location.host;
    }

    function defaultServerValue() {
        return window.location.hostname || "127.0.0.1";
    }

    function parseTarget(value) {
        var raw = (value || "").trim().replace(/^[a-z]+:\/\//i, "").replace(/\/.*$/, "");
        if (!raw) {
            return { host: window.location.hostname, port: window.location.port, sameOrigin: true };
        }
        var host = raw;
        var port = "";
        var lastColon = raw.lastIndexOf(":");
        if (lastColon > -1 && raw.indexOf("]") === -1) {
            host = raw.slice(0, lastColon);
            port = raw.slice(lastColon + 1);
        }
        var sameHost = host.toLowerCase() === window.location.hostname.toLowerCase();
        var effectivePort = port || (sameHost ? window.location.port : "8080");
        var sameOrigin = sameHost && (effectivePort === window.location.port || (!effectivePort && !window.location.port));
        return {
            host: host,
            port: effectivePort,
            sameOrigin: sameOrigin,
        };
    }

    function navigateToServer(target) {
        var portPart = target.port ? ":" + target.port : "";
        var url = window.location.protocol + "//" + target.host + portPart + "/";
        window.location.assign(url);
    }

    function capabilities() {
        var caps = ["websocket", "http"];
        if (window.location.protocol === "https:") {
            caps.push("https");
        }
        return caps;
    }

    async function createSession(username) {
        var payload = {
            username: username,
            identity_token: readIdentityToken(),
            capabilities: capabilities(),
        };
        var response = await fetch("/api/session", {
            method: "POST",
            credentials: "same-origin",
            headers: {
                "Content-Type": "application/json",
                "X-PM-Client": "web",
            },
            body: JSON.stringify(payload),
        });
        var data = null;
        try {
            data = await response.json();
        } catch (error) {
            data = null;
        }
        if (!response.ok) {
            var message = data && data.error && data.error.message
                ? data.error.message
                : "Connexion impossible (" + response.status + ").";
            throw new Error(message);
        }
        return data;
    }

    async function resumeExistingSession() {
        try {
            var response = await fetch("/api/session/current", {
                credentials: "same-origin",
                headers: { "Accept": "application/json" },
            });
            var data = response.ok ? await response.json().catch(function () { return null; }) : null;
            if (data && data.authenticated !== false && data.user) {
                window.location.replace("/messenger");
                return true;
            }
        } catch (error) {
            /* Offline or no session: stay on the login page. */
        }
        return false;
    }

    function wireDiscovery() {
        if (!discoverButton) {
            return;
        }
        discoverButton.addEventListener("click", async function () {
            discoverButton.disabled = true;
            setStatus("Recherche des serveurs sur le réseau local…");
            if (discoveryResults) {
                discoveryResults.hidden = true;
            }
            if (discoveredServers) {
                discoveredServers.replaceChildren();
            }
            try {
                var response = await fetch("/api/discovery/servers", {
                    credentials: "same-origin",
                    headers: { "Accept": "application/json" },
                });
                var data = await response.json();
                if (!response.ok) {
                    setStatus("Recherche impossible.", "error");
                    return;
                }
                if (!data.available) {
                    setStatus(data.message || "Découverte indisponible.", "error");
                    return;
                }
                var servers = Array.isArray(data.servers) ? data.servers : [];
                if (servers.length === 0) {
                    setStatus("Aucun serveur détecté. Saisissez son adresse IP manuellement.", "error");
                    return;
                }
                setStatus(servers.length + " serveur(s) détecté(s).", "success");
                if (discoveryResults) {
                    discoveryResults.hidden = false;
                }
                servers.forEach(function (server) {
                    var row = document.createElement("div");
                    row.className = "discovered-server";

                    var meta = document.createElement("div");
                    var name = document.createElement("div");
                    name.textContent = server.name || "Serveur sans nom";
                    var address = document.createElement("div");
                    address.className = "server-meta";
                    address.textContent = (server.host || "") + ":" + (server.port || "");
                    meta.appendChild(name);
                    meta.appendChild(address);

                    var button = document.createElement("button");
                    button.type = "button";
                    button.className = "btn btn-sm btn-outline-secondary";
                    button.textContent = "Utiliser";
                    button.addEventListener("click", function () {
                        if (serverInput) {
                            serverInput.value = (server.host || "") + ":" + (server.port || "");
                        }
                        setStatus("Serveur sélectionné : " + (server.name || server.host), "success");
                    });

                    row.appendChild(meta);
                    row.appendChild(button);
                    if (discoveredServers) {
                        discoveredServers.appendChild(row);
                    }
                });
            } catch (error) {
                setStatus("La recherche a échoué : " + error.message, "error");
            } finally {
                discoverButton.disabled = false;
            }
        });
    }

    function wireForm() {
        if (!form) {
            return;
        }
        form.addEventListener("submit", async function (event) {
            event.preventDefault();
            var username = (usernameInput.value || "").trim().replace(/\s+/g, " ");
            if (username.length < 2) {
                setStatus("Saisissez un pseudonyme d'au moins 2 caractères.", "error");
                usernameInput.focus();
                return;
            }

            var target = parseTarget(serverInput.value);
            if (!target.sameOrigin) {
                setStatus("Redirection vers " + target.host + "…");
                navigateToServer(target);
                return;
            }

            connectButton.disabled = true;
            setStatus("Connexion au serveur…");
            try {
                var data = await createSession(username);
                if (data && data.identity_token) {
                    storeIdentityToken(data.identity_token);
                }
                setStatus("Connecté. Ouverture de la messagerie…", "success");
                window.location.assign("/messenger");
            } catch (error) {
                setStatus(error.message || "Connexion impossible.", "error");
                connectButton.disabled = false;
            }
        });
    }

    document.addEventListener("DOMContentLoaded", function () {
        if (serverInput) {
            serverInput.value = defaultServerValue();
        }
        wireForm();
        wireDiscovery();
        resumeExistingSession();
    });
})();
