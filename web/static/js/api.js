/* Small fetch/XHR wrapper for the Python Messenger API. */

export class ApiError extends Error {
    constructor(message, code, status) {
        super(message);
        this.name = "ApiError";
        this.code = code || "error";
        this.status = status || 0;
        this.aborted = this.code === "aborted";
    }
}

async function readBody(response) {
    const contentType = response.headers.get("Content-Type") || "";
    if (contentType.includes("application/json")) {
        try {
            return await response.json();
        } catch (error) {
            return null;
        }
    }
    try {
        return { error: { message: await response.text() } };
    } catch (error) {
        return null;
    }
}

function errorFromResponse(response, data) {
    const info = data && data.error ? data.error : null;
    const message = info && info.message
        ? info.message
        : "Erreur serveur (" + response.status + ").";
    const code = info && info.code ? info.code : "http_" + response.status;
    return new ApiError(message, code, response.status);
}

export async function api(path, options) {
    const opts = Object.assign({ method: "GET" }, options || {});
    const headers = Object.assign(
        { "Accept": "application/json" },
        opts.headers || {}
    );
    let body = opts.body;
    if (body !== undefined && !(body instanceof FormData)) {
        headers["Content-Type"] = "application/json";
        body = JSON.stringify(body);
    }
    if (opts.method !== "GET") {
        headers["X-PM-Client"] = "web";
    }
    const response = await fetch(path, {
        method: opts.method,
        headers: headers,
        body: body,
        credentials: "same-origin",
    });
    const data = await readBody(response);
    if (!response.ok) {
        throw errorFromResponse(response, data);
    }
    return data;
}

export function getCurrentSession() {
    return api("/api/session/current");
}

export function logout() {
    return api("/api/session", { method: "DELETE" });
}

export function refreshUsers() {
    return api("/api/users");
}

export function discoverServers() {
    return api("/api/discovery/servers");
}

/**
 * Upload a file with real progress and cancellation support.
 * Returns { promise, abort }.
 */
export function uploadFile(file, options) {
    const opts = options || {};
    const xhr = new XMLHttpRequest();
    const promise = new Promise(function (resolve, reject) {
        xhr.open("POST", "/api/files/upload", true);
        xhr.withCredentials = true;
        xhr.setRequestHeader("Accept", "application/json");
        xhr.setRequestHeader("X-PM-Client", "web");

        if (xhr.upload) {
            xhr.upload.onprogress = function (event) {
                if (event.lengthComputable && typeof opts.onProgress === "function") {
                    opts.onProgress(event.loaded, event.total);
                }
            };
        }

        xhr.onload = function () {
            let data = null;
            try {
                data = JSON.parse(xhr.responseText);
            } catch (error) {
                data = null;
            }
            if (xhr.status >= 200 && xhr.status < 300) {
                resolve(data);
                return;
            }
            const info = data && data.error ? data.error : null;
            reject(new ApiError(
                info && info.message ? info.message : "L'envoi du fichier a échoué.",
                info && info.code ? info.code : "upload_failed",
                xhr.status
            ));
        };
        xhr.onerror = function () {
            reject(new ApiError("Connexion interrompue pendant l'envoi du fichier.", "network_error", 0));
        };
        xhr.onabort = function () {
            reject(new ApiError("Transfert annulé.", "aborted", 0));
        };
        xhr.ontimeout = function () {
            reject(new ApiError("Délai d'envoi dépassé.", "timeout", 0));
        };

        const form = new FormData();
        form.append("file", file, file.name);
        xhr.send(form);
    });

    return {
        promise: promise,
        abort: function () {
            try {
                xhr.abort();
            } catch (error) {
                /* already finished */
            }
        },
    };
}
