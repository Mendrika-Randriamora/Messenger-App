/* DOM rendering for the messenger. All user data is inserted with textContent. */

import {
    store,
    PUBLIC_ID,
    sortedConversations,
    activeConversation,
    peerForConversation,
    filesForConversation,
    transferPlanFor,
} from "./state.js";

export const el = {};

const CAPABILITY_LABELS = {
    websocket: "WebSocket",
    http: "HTTP",
    https: "HTTPS",
    tcp_direct: "TCP direct",
    ftps: "FTPS",
    sftp: "SFTP",
    udp_discovery: "UDP",
};

const MODE_LABELS = {
    direct: "Direct",
    relay: "Relais serveur",
    server: "Serveur",
    local: "Local",
};

const KIND_ICONS = {
    image: "bi-file-earmark-image",
    audio: "bi-file-earmark-music",
    video: "bi-file-earmark-play",
    archive: "bi-file-earmark-zip",
    document: "bi-file-earmark-text",
    text: "bi-file-earmark-text",
    other: "bi-file-earmark",
};

export function initDom() {
    [
        "sidebar", "sidebar-backdrop", "self-label", "theme-toggle", "logout-button",
        "new-conversation-button", "refresh-users-button", "conversation-list",
        "conversation-count", "user-list", "user-count", "connection-state",
        "open-sidebar-button", "chat-avatar", "chat-title", "chat-subtitle",
        "toggle-info-button", "messages", "reply-preview", "reply-author",
        "reply-text", "cancel-reply-button", "upload-status", "upload-label",
        "upload-percent", "cancel-upload-button", "upload-progress",
        "upload-progress-bar", "composer-form", "attach-button", "file-input",
        "message-input", "send-button", "char-count", "info-pane", "info-title",
        "close-info-button", "info-name", "info-ip", "info-local-ip",
        "info-user-id", "info-capabilities", "info-files", "info-transfers",
        "server-name", "server-protocols", "server-relay",
        "new-conversation-modal", "new-conversation-search", "user-select-list",
        "selected-count", "start-conversations-button", "multi-target-banner",
        "multi-target-text", "clear-targets-button", "main-content",
    ].forEach(function (id) {
        const key = id.replace(/-([a-z])/g, function (_, letter) {
            return letter.toUpperCase();
        });
        el[key] = document.getElementById(id);
    });
}

/* -------------------------------------------------------------------------- */
/* Formatting helpers                                                         */
/* -------------------------------------------------------------------------- */
export function formatBytes(bytes) {
    const value = Number(bytes) || 0;
    if (value < 1024) {
        return value + " o";
    }
    const units = ["Ko", "Mo", "Go", "To"];
    let size = value / 1024;
    let unit = 0;
    while (size >= 1024 && unit < units.length - 1) {
        size /= 1024;
        unit += 1;
    }
    return size.toFixed(size >= 10 ? 0 : 1).replace(".", ",") + " " + units[unit];
}

function pad(number) {
    return String(number).padStart(2, "0");
}

export function formatTime(isoValue) {
    const date = isoValue ? new Date(isoValue) : new Date();
    if (Number.isNaN(date.getTime())) {
        return "";
    }
    return pad(date.getHours()) + ":" + pad(date.getMinutes());
}

function formatRowTime(timestamp) {
    if (!timestamp) {
        return "";
    }
    const date = new Date(timestamp);
    const now = new Date();
    if (date.toDateString() === now.toDateString()) {
        return formatTime(date.toISOString());
    }
    return pad(date.getDate()) + "/" + pad(date.getMonth() + 1);
}

function formatDay(isoValue) {
    const date = new Date(isoValue);
    const today = new Date();
    const yesterday = new Date();
    yesterday.setDate(today.getDate() - 1);
    if (date.toDateString() === today.toDateString()) {
        return "Aujourd'hui";
    }
    if (date.toDateString() === yesterday.toDateString()) {
        return "Hier";
    }
    return date.toLocaleDateString("fr-FR", { day: "2-digit", month: "long", year: "numeric" });
}

function dayKey(isoValue) {
    const date = new Date(isoValue);
    return date.getFullYear() + "-" + date.getMonth() + "-" + date.getDate();
}

export function initials(name) {
    const parts = String(name || "?").trim().split(/\s+/).filter(Boolean);
    if (!parts.length) {
        return "?";
    }
    if (parts.length === 1) {
        return parts[0].slice(0, 2).toUpperCase();
    }
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}

function hashString(value) {
    let hash = 0;
    const text = String(value || "");
    for (let index = 0; index < text.length; index += 1) {
        hash = ((hash << 5) - hash + text.charCodeAt(index)) | 0;
    }
    return Math.abs(hash);
}

export function avatarColor(value) {
    return "avatar-color-" + (hashString(value) % 6);
}

function makeIcon(name) {
    const icon = document.createElement("i");
    icon.className = "bi " + name;
    icon.setAttribute("aria-hidden", "true");
    return icon;
}

function makeAvatar(user, options) {
    const opts = options || {};
    const avatar = document.createElement("span");
    avatar.className = "avatar" + (opts.small ? " avatar-sm" : "");
    avatar.setAttribute("aria-hidden", "true");
    if (opts.public) {
        avatar.classList.add("avatar-public");
        avatar.appendChild(makeIcon("bi-people"));
        return avatar;
    }
    avatar.classList.add(avatarColor(user && user.id ? user.id : "unknown"));
    avatar.textContent = initials(user && (user.display_name || user.username) ? (user.display_name || user.username) : "?");
    return avatar;
}

function messagePreview(conversation) {
    const last = conversation.messages[conversation.messages.length - 1];
    if (!last) {
        return conversation.type === "public" ? "Salon général" : "Aucun message";
    }
    let text = last.body || "";
    if (!text && last.attachment) {
        text = "Fichier : " + last.attachment.filename;
    }
    text = text.replace(/\s+/g, " ").trim();
    if (text.length > 72) {
        text = text.slice(0, 71) + "…";
    }
    return (last.outgoing ? "Vous : " : "") + text;
}

/* -------------------------------------------------------------------------- */
/* Sidebar                                                                    */
/* -------------------------------------------------------------------------- */
export function renderSelf(user) {
    if (!el.selfLabel || !user) {
        return;
    }
    el.selfLabel.textContent = user.display_name || user.username || "Utilisateur";
}

export function renderConversations() {
    if (!el.conversationList) {
        return;
    }
    el.conversationList.replaceChildren();
    const conversations = sortedConversations();
    conversations.forEach(function (conversation) {
        const row = document.createElement("button");
        row.type = "button";
        row.className = "list-row" + (conversation.id === store.activeId ? " is-active" : "");
        row.dataset.conversationId = conversation.id;

        if (conversation.type === "public") {
            row.appendChild(makeAvatar(null, { public: true }));
        } else {
            row.appendChild(makeAvatar(peerForConversation(conversation)));
        }

        const main = document.createElement("span");
        main.className = "row-main";

        const title = document.createElement("span");
        title.className = "row-title";
        const titleText = document.createElement("span");
        titleText.textContent = conversation.type === "public"
            ? "Conversation publique"
            : (conversation.peerName || "Utilisateur");
        title.appendChild(titleText);

        const rowTime = document.createElement("span");
        rowTime.className = "row-time";
        rowTime.textContent = formatRowTime(conversation.lastAt);
        title.appendChild(rowTime);

        const subtitle = document.createElement("span");
        subtitle.className = "row-subtitle";
        subtitle.textContent = messagePreview(conversation);

        main.appendChild(title);
        main.appendChild(subtitle);
        row.appendChild(main);

        if (conversation.unread > 0) {
            const badge = document.createElement("span");
            badge.className = "unread-badge";
            badge.textContent = conversation.unread > 99 ? "99+" : String(conversation.unread);
            badge.setAttribute("aria-label", conversation.unread + " message(s) non lus");
            row.appendChild(badge);
        }
        el.conversationList.appendChild(row);
    });
    if (el.conversationCount) {
        el.conversationCount.textContent = String(conversations.length);
    }
    updateDocumentTitle();
}

export function renderUsers() {
    if (!el.userList) {
        return;
    }
    el.userList.replaceChildren();
    const selfId = store.self ? store.self.id : null;
    const users = Array.from(store.users.values())
        .filter(function (user) { return user.id !== selfId; })
        .sort(function (left, right) {
            return String(left.display_name).localeCompare(String(right.display_name), "fr");
        });

    if (!users.length) {
        const empty = document.createElement("div");
        empty.className = "p-3 small text-muted";
        empty.textContent = "Aucun autre utilisateur connecté pour le moment.";
        el.userList.appendChild(empty);
    }

    users.forEach(function (user) {
        const row = document.createElement("button");
        row.type = "button";
        row.className = "list-row";
        row.dataset.userId = user.id;
        row.appendChild(makeAvatar(user));

        const main = document.createElement("span");
        main.className = "row-main";
        const title = document.createElement("span");
        title.className = "row-title";
        const name = document.createElement("span");
        name.textContent = user.display_name || user.username;
        title.appendChild(name);
        if ((user.capabilities || []).includes("tcp_direct")) {
            const tag = document.createElement("span");
            tag.className = "tag";
            tag.textContent = "TCP";
            tag.title = "Ce client accepte les transferts TCP directs";
            title.appendChild(tag);
        }
        const subtitle = document.createElement("span");
        subtitle.className = "row-subtitle";
        subtitle.textContent = user.ip_address || "Adresse inconnue";
        main.appendChild(title);
        main.appendChild(subtitle);
        row.appendChild(main);
        el.userList.appendChild(row);
    });

    if (el.userCount) {
        el.userCount.textContent = String(users.length);
    }
}

export function renderUserSelectList(query, selectedIds) {
    if (!el.userSelectList) {
        return;
    }
    el.userSelectList.replaceChildren();
    const selfId = store.self ? store.self.id : null;
    const needle = String(query || "").trim().toLowerCase();
    const selected = selectedIds || new Set();
    const users = Array.from(store.users.values())
        .filter(function (user) {
            if (user.id === selfId) {
                return false;
            }
            if (!needle) {
                return true;
            }
            return String(user.display_name || user.username || "").toLowerCase().includes(needle);
        })
        .sort(function (left, right) {
            return String(left.display_name).localeCompare(String(right.display_name), "fr");
        });

    if (!users.length) {
        const empty = document.createElement("div");
        empty.className = "p-3 small text-muted";
        empty.textContent = needle
            ? "Aucun utilisateur ne correspond à cette recherche."
            : "Aucun autre utilisateur connecté.";
        el.userSelectList.appendChild(empty);
        return;
    }

    users.forEach(function (user) {
        const label = document.createElement("label");
        label.className = "user-select-row";
        label.dataset.userId = user.id;

        const checkbox = document.createElement("input");
        checkbox.type = "checkbox";
        checkbox.className = "form-check-input mt-0";
        checkbox.value = user.id;
        checkbox.checked = selected.has(user.id);
        checkbox.dataset.userSelect = "true";
        checkbox.setAttribute("aria-label", "Sélectionner " + (user.display_name || user.username));

        label.appendChild(checkbox);
        label.appendChild(makeAvatar(user, { small: true }));

        const meta = document.createElement("span");
        meta.className = "user-meta";
        const name = document.createElement("span");
        name.className = "user-name d-block";
        name.textContent = user.display_name || user.username;
        const sub = document.createElement("span");
        sub.className = "user-sub d-block";
        sub.textContent = user.ip_address || "Adresse inconnue";
        meta.appendChild(name);
        meta.appendChild(sub);
        label.appendChild(meta);

        el.userSelectList.appendChild(label);
    });
}

/* -------------------------------------------------------------------------- */
/* Chat header and messages                                                   */
/* -------------------------------------------------------------------------- */
export function renderChatHeader() {
    const conversation = activeConversation();
    if (!conversation) {
        return;
    }
    const peer = peerForConversation(conversation);
    if (el.chatAvatar) {
        const parent = el.chatAvatar.parentNode;
        const replacement = conversation.type === "public"
            ? makeAvatar(null, { public: true })
            : makeAvatar(peer);
        replacement.id = "chat-avatar";
        parent.replaceChild(replacement, el.chatAvatar);
        el.chatAvatar = replacement;
    }
    if (conversation.type === "public") {
        el.chatTitle.textContent = "Conversation publique";
        const count = Math.max(0, store.users.size - 1);
        el.chatSubtitle.textContent = count + " autre(s) utilisateur(s) connecté(s) · historique en mémoire";
    } else {
        el.chatTitle.textContent = peer.display_name || peer.username || "Utilisateur";
        const targetCount = store.targets.length > 1 ? store.targets.length : 0;
        const parts = ["Conversation privée"];
        if (targetCount) {
            parts.push("copie à " + targetCount + " destinataires (séparés)");
        }
        el.chatSubtitle.textContent = parts.join(" · ");
    }
}

export function renderMessages(scrollToBottom) {
    const conversation = activeConversation();
    if (!conversation || !el.messages) {
        return;
    }
    el.messages.replaceChildren();
    if (!conversation.messages.length) {
        el.messages.appendChild(emptyMessagesState(conversation));
    } else {
        let lastDay = null;
        conversation.messages.forEach(function (message) {
            const key = dayKey(message.created_at);
            if (key !== lastDay) {
                el.messages.appendChild(daySeparator(formatDay(message.created_at)));
                lastDay = key;
            }
            el.messages.appendChild(buildMessageElement(message));
        });
        el.messages.dataset.lastDay = lastDay;
    }
    if (scrollToBottom !== false) {
        el.messages.scrollTop = el.messages.scrollHeight;
    }
}

function emptyMessagesState(conversation) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.appendChild(makeIcon("bi-chat-square-dots"));
    const text = document.createElement("div");
    text.textContent = conversation.type === "public"
        ? "Aucun message public pour le moment. Écrivez le premier message, visible par tous les utilisateurs connectés."
        : "Aucun message dans cette conversation. Les messages restent uniquement en mémoire pendant la session.";
    empty.appendChild(text);
    return empty;
}

function daySeparator(label) {
    const separator = document.createElement("div");
    separator.className = "day-separator";
    separator.textContent = label;
    return separator;
}

export function appendMessageToView(message) {
    const conversation = activeConversation();
    if (!conversation || message.conversation_id !== conversation.id) {
        return;
    }
    if (el.messages.querySelector(".empty-state")) {
        renderMessages();
        return;
    }
    const key = dayKey(message.created_at);
    if (el.messages.dataset.lastDay !== key) {
        el.messages.appendChild(daySeparator(formatDay(message.created_at)));
        el.messages.dataset.lastDay = key;
    }
    el.messages.appendChild(buildMessageElement(message));
    el.messages.scrollTop = el.messages.scrollHeight;
}

function ackInfo(message) {
    if (message.status === "distributed") {
        return { icon: "bi-check2-all", label: "Distribué", status: "distributed", title: "Le destinataire a accusé réception." };
    }
    if (message.status === "failed") {
        return {
            icon: "bi-exclamation-triangle",
            label: "Échec",
            status: "failed",
            title: message.error || "La distribution a échoué.",
        };
    }
    if (message.queued) {
        return {
            icon: "bi-clock",
            label: "Envoyé",
            status: "sent",
            title: "Le serveur a accepté le message et le remettra à la reconnexion du destinataire.",
        };
    }
    return {
        icon: "bi-check",
        label: "Envoyé",
        status: "sent",
        title: "Le serveur a accepté le message.",
    };
}

function buildAcknowledgement(message) {
    const info = ackInfo(message);
    const ack = document.createElement("span");
    ack.className = "ack";
    ack.dataset.status = info.status;
    ack.title = info.title;
    ack.appendChild(makeIcon(info.icon));
    const label = document.createElement("span");
    label.textContent = info.label;
    ack.appendChild(label);
    return ack;
}

function buildMessageMeta(message) {
    const meta = document.createElement("div");
    meta.className = "message-meta";
    const time = document.createElement("span");
    time.textContent = formatTime(message.created_at);
    time.title = new Date(message.created_at).toLocaleString("fr-FR");
    meta.appendChild(time);
    if (message.pending) {
        const pending = document.createElement("span");
        pending.className = "tag";
        pending.textContent = "en attente";
        pending.title = "Message mis en file d'attente et livré à la reconnexion.";
        meta.appendChild(pending);
    }
    if (message.outgoing) {
        meta.appendChild(buildAcknowledgement(message));
    }
    return meta;
}

function refreshMessageMeta(message) {
    const node = document.getElementById("msg-" + message.message_id);
    if (!node) {
        return;
    }
    const old = node.querySelector(".message-meta");
    if (old) {
        old.replaceWith(buildMessageMeta(message));
    }
}

export function updateMessageView(message) {
    if (message) {
        refreshMessageMeta(message);
    }
}

function buildQuotedReply(message) {
    const quoted = document.createElement("div");
    quoted.className = "quoted";
    quoted.dataset.action = "jump";
    quoted.dataset.targetMessage = message.reply_to.message_id;
    quoted.title = "Afficher le message d'origine";
    const author = document.createElement("span");
    author.className = "quoted-author";
    author.textContent = message.reply_to.author_name;
    const text = document.createElement("span");
    text.className = "quoted-text";
    text.textContent = message.reply_to.excerpt;
    quoted.appendChild(author);
    quoted.appendChild(text);
    return quoted;
}

function buildAttachmentCard(attachment) {
    const plan = transferPlanFor(attachment.attachment_id);
    const card = document.createElement("div");
    card.className = "attachment-card";

    const head = document.createElement("div");
    head.className = "attachment-head";
    const iconBox = document.createElement("span");
    iconBox.className = "attachment-icon";
    iconBox.appendChild(makeIcon(KIND_ICONS[attachment.kind] || "bi-file-earmark"));
    head.appendChild(iconBox);

    const info = document.createElement("div");
    info.className = "attachment-info";
    const name = document.createElement("div");
    name.className = "attachment-name";
    name.textContent = attachment.filename;
    name.title = attachment.filename;
    const sub = document.createElement("div");
    sub.className = "attachment-sub";
    sub.textContent = formatBytes(attachment.size) + " · " + attachment.mime_type;
    info.appendChild(name);
    info.appendChild(sub);
    head.appendChild(info);
    card.appendChild(head);

    const inlineUrl = attachment.download_url.indexOf("?") >= 0
        ? attachment.download_url + "&inline=1"
        : attachment.download_url + "?inline=1";

    if (attachment.kind === "image" && attachment.inline) {
        const preview = document.createElement("div");
        preview.className = "attachment-preview";
        const link = document.createElement("a");
        link.href = inlineUrl;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.title = "Ouvrir l'image";
        const image = document.createElement("img");
        image.src = inlineUrl;
        image.alt = "Aperçu de " + attachment.filename;
        image.loading = "lazy";
        link.appendChild(image);
        preview.appendChild(link);
        card.appendChild(preview);
    } else if (attachment.kind === "audio") {
        const preview = document.createElement("div");
        preview.className = "attachment-preview";
        const audio = document.createElement("audio");
        audio.controls = true;
        audio.preload = "metadata";
        audio.src = inlineUrl;
        preview.appendChild(audio);
        card.appendChild(preview);
    } else if (attachment.kind === "video") {
        const preview = document.createElement("div");
        preview.className = "attachment-preview";
        const video = document.createElement("video");
        video.controls = true;
        video.preload = "metadata";
        video.playsInline = true;
        video.src = inlineUrl;
        preview.appendChild(video);
        card.appendChild(preview);
    }

    const actions = document.createElement("div");
    actions.className = "attachment-actions";
    const download = document.createElement("a");
    download.className = "btn btn-sm btn-outline-secondary";
    download.href = attachment.download_url;
    download.setAttribute("download", attachment.filename);
    download.appendChild(makeIcon("bi-download"));
    download.appendChild(document.createTextNode(" Télécharger"));
    actions.appendChild(download);

    if (attachment.ftps || attachment.sftp) {
        const details = document.createElement("details");
        details.className = "small w-100 mt-1";
        const summary = document.createElement("summary");
        summary.textContent = "Accès FTPS / SFTP";
        details.appendChild(summary);
        [attachment.ftps, attachment.sftp].forEach(function (access) {
            if (!access) {
                return;
            }
            const line = document.createElement("div");
            line.className = "attachment-hash mt-1";
            line.textContent = access.protocol.toUpperCase() + " — " + access.host + ":" + access.port +
                " · " + access.username + " · " + access.password + " · " + access.remote_path;
            line.title = "Identifiants temporaires valables jusqu'à expiration du fichier.";
            details.appendChild(line);
        });
        actions.appendChild(details);
    }
    card.appendChild(actions);

    const hash = document.createElement("div");
    hash.className = "attachment-hash px-2 pb-2";
    const planText = plan && plan.selection
        ? plan.selection.protocol.toUpperCase() + " · " + (MODE_LABELS[plan.selection.mode] || plan.selection.mode)
        : "Relais serveur HTTP";
    hash.textContent = "SHA-256 " + attachment.sha256.slice(0, 16) + "… · " + planText;
    hash.title = "SHA-256 complet : " + attachment.sha256 + (plan && plan.selection ? "\n" + plan.selection.reason : "");
    card.appendChild(hash);

    return card;
}

function buildMessageElement(message) {
    const wrapper = document.createElement("div");
    wrapper.className = "message" + (message.outgoing ? " is-outgoing" : "");
    wrapper.id = "msg-" + message.message_id;
    wrapper.dataset.messageId = message.message_id;

    if (!message.outgoing) {
        const sender = store.users.get(message.sender_id) || { id: message.sender_id, display_name: message.sender_name };
        wrapper.appendChild(makeAvatar(sender, { small: true }));
    }

    const body = document.createElement("div");
    body.className = "message-body";

    if (!message.outgoing) {
        const head = document.createElement("div");
        head.className = "message-head";
        const author = document.createElement("span");
        author.className = "author";
        author.textContent = message.sender_name;
        head.appendChild(author);
        body.appendChild(head);
    }

    const bubble = document.createElement("div");
    bubble.className = "message-bubble";
    if (message.reply_to) {
        bubble.appendChild(buildQuotedReply(message));
    }
    if (message.body) {
        const text = document.createElement("span");
        text.textContent = message.body;
        bubble.appendChild(text);
    }
    if (message.attachment) {
        bubble.appendChild(buildAttachmentCard(message.attachment));
    }
    body.appendChild(bubble);
    body.appendChild(buildMessageMeta(message));

    const actions = document.createElement("div");
    actions.className = "message-actions";
    const replyButton = document.createElement("button");
    replyButton.type = "button";
    replyButton.className = "btn btn-sm";
    replyButton.dataset.action = "reply";
    replyButton.dataset.messageId = message.message_id;
    replyButton.title = "Répondre à ce message";
    replyButton.appendChild(makeIcon("bi-reply"));
    replyButton.appendChild(document.createTextNode(" Répondre"));
    actions.appendChild(replyButton);
    body.appendChild(actions);

    wrapper.appendChild(body);
    return wrapper;
}

export function scrollToMessage(messageId) {
    const node = document.getElementById("msg-" + messageId);
    if (!node) {
        toast("Le message d'origine n'est plus visible dans cette session.", "warning");
        return;
    }
    node.scrollIntoView({ block: "center" });
    node.classList.add("is-target");
    window.setTimeout(function () {
        node.classList.remove("is-target");
    }, 2500);
}

/* -------------------------------------------------------------------------- */
/* Composer helpers                                                           */
/* -------------------------------------------------------------------------- */
export function renderReplyPreview(reply) {
    if (!el.replyPreview) {
        return;
    }
    if (!reply) {
        el.replyPreview.hidden = true;
        el.replyAuthor.textContent = "";
        el.replyText.textContent = "";
        return;
    }
    el.replyPreview.hidden = false;
    el.replyAuthor.textContent = reply.author_name;
    el.replyText.textContent = reply.excerpt;
}

export function renderMultiTargets(targets) {
    if (!el.multiTargetBanner) {
        return;
    }
    if (!targets || targets.length < 2) {
        el.multiTargetBanner.hidden = true;
        el.multiTargetText.textContent = "";
        return;
    }
    const names = targets.map(function (userId) {
        const user = store.users.get(userId);
        return user ? (user.display_name || user.username) : "Utilisateur";
    });
    el.multiTargetBanner.hidden = false;
    el.multiTargetText.textContent = "Envoi à " + targets.length + " destinataires : " +
        names.join(", ") + " — chaque conversation reste individuelle.";
}

export function renderUpload(state) {
    if (!el.uploadStatus) {
        return;
    }
    if (!state) {
        el.uploadStatus.hidden = true;
        el.uploadProgressBar.style.width = "0%";
        el.uploadProgress.setAttribute("aria-valuenow", "0");
        el.uploadLabel.textContent = "";
        el.uploadPercent.textContent = "0 %";
        return;
    }
    el.uploadStatus.hidden = false;
    const percent = Math.max(0, Math.min(100, Math.round(state.percent || 0)));
    el.uploadLabel.textContent = state.filename + (state.phase === "sharing" ? " — partage…" : "");
    el.uploadPercent.textContent = percent + " %";
    el.uploadProgressBar.style.width = percent + "%";
    el.uploadProgress.setAttribute("aria-valuenow", String(percent));
}

export function renderCharCount(length, maximum) {
    if (!el.charCount) {
        return;
    }
    el.charCount.textContent = length + " / " + maximum;
    el.charCount.dataset.over = length > maximum ? "true" : "false";
}

export function renderConnection(state) {
    if (!el.connectionState) {
        return;
    }
    el.connectionState.replaceChildren();
    let icon = "bi-circle-fill";
    let label = "Hors ligne";
    let tone = "text-muted";
    if (state === "online") {
        label = "Connecté";
        tone = "text-success";
    } else if (state === "connecting") {
        icon = "bi-arrow-repeat";
        label = "Connexion…";
        tone = "text-warning";
    } else if (state === "reconnecting") {
        icon = "bi-arrow-repeat";
        label = "Reconnexion…";
        tone = "text-warning";
    }
    const i = makeIcon(icon);
    el.connectionState.appendChild(i);
    el.connectionState.appendChild(document.createTextNode(" " + label));
    el.connectionState.className = tone;
}

/* -------------------------------------------------------------------------- */
/* Information panel                                                          */
/* -------------------------------------------------------------------------- */
export function renderInfo() {
    if (!el.infoTitle) {
        return;
    }
    const conversation = activeConversation();
    const peer = peerForConversation(conversation);
    if (conversation.type === "public") {
        el.infoTitle.textContent = "Conversation publique";
        el.infoName.textContent = "Tous les utilisateurs";
        el.infoIp.textContent = "—";
        el.infoLocalIp.textContent = "—";
        el.infoUserId.textContent = "—";
        el.infoCapabilities.textContent = "—";
    } else {
        el.infoTitle.textContent = "Informations";
        el.infoName.textContent = peer.display_name || peer.username || "—";
        el.infoIp.textContent = peer.ip_address || "—";
        el.infoLocalIp.textContent = peer.local_ip || "—";
        el.infoUserId.textContent = peer.id || "—";
        el.infoUserId.title = peer.id || "";
        const labels = (peer.capabilities || []).map(function (capability) {
            return CAPABILITY_LABELS[capability] || capability;
        });
        el.infoCapabilities.textContent = labels.length ? labels.join(", ") : "—";
    }

    renderFileHistory(conversation);
    renderServerInfo();
}

function renderFileHistory(conversation) {
    if (!el.infoFiles) {
        return;
    }
    el.infoFiles.replaceChildren();
    const files = filesForConversation(conversation);
    if (!files.length) {
        const empty = document.createElement("p");
        empty.className = "text-muted mb-0 small";
        empty.textContent = "Aucun fichier échangé dans cette conversation.";
        el.infoFiles.appendChild(empty);
        return;
    }
    files.slice(-30).reverse().forEach(function (entry) {
        const row = document.createElement("div");
        row.className = "file-history-item";
        const info = document.createElement("div");
        info.className = "file-name";
        const link = document.createElement("a");
        link.href = entry.attachment.download_url;
        link.setAttribute("download", entry.attachment.filename);
        link.textContent = entry.attachment.filename;
        info.appendChild(link);
        const size = document.createElement("div");
        size.className = "file-size";
        size.textContent = formatBytes(entry.attachment.size);
        row.appendChild(info);
        row.appendChild(size);
        el.infoFiles.appendChild(row);
    });
}

function renderServerInfo() {
    const server = store.server;
    if (!server) {
        return;
    }
    el.serverName.textContent = server.name + " " + (server.version || "");
    el.serverProtocols.textContent = (server.capabilities || []).join(", ") || "—";
    let fileMode = "Relais HTTP";
    if (store.plan && store.plan.selection) {
        fileMode = store.plan.selection.protocol.toUpperCase() + " · " +
            (MODE_LABELS[store.plan.selection.mode] || store.plan.selection.mode);
    }
    el.serverRelay.textContent = "WebSocket (relais) · fichiers " + fileMode;
}

export function renderTransferInfo() {
    if (!el.infoTransfers) {
        return;
    }
    el.infoTransfers.replaceChildren();
    const plan = store.plan;
    if (!plan || !plan.selection) {
        const empty = document.createElement("p");
        empty.className = "text-muted mb-0 small";
        empty.textContent = "Aucun transfert pour le moment. Le mode réellement utilisé sera affiché ici.";
        el.infoTransfers.appendChild(empty);
        return;
    }
    const protocol = document.createElement("div");
    protocol.className = "info-row";
    const key = document.createElement("span");
    key.className = "info-key";
    key.textContent = "Protocole";
    const value = document.createElement("span");
    value.className = "info-value";
    value.textContent = plan.selection.protocol.toUpperCase() + " · " +
        (MODE_LABELS[plan.selection.mode] || plan.selection.mode);
    protocol.appendChild(key);
    protocol.appendChild(value);
    el.infoTransfers.appendChild(protocol);

    const reason = document.createElement("p");
    reason.className = "text-muted small mb-0 mt-2";
    reason.textContent = plan.selection.reason;
    el.infoTransfers.appendChild(reason);
}

/* -------------------------------------------------------------------------- */
/* Toasts & document title                                                    */
/* -------------------------------------------------------------------------- */
export function toast(message, tone) {
    const container = document.getElementById("toast-container");
    if (!container) {
        return;
    }
    const node = document.createElement("div");
    node.className = "pm-toast";
    node.dataset.tone = tone || "info";
    node.setAttribute("role", tone === "error" ? "alert" : "status");
    node.textContent = message;
    container.appendChild(node);
    while (container.children.length > 4) {
        container.removeChild(container.firstChild);
    }
    window.setTimeout(function () {
        if (node.parentNode) {
            node.parentNode.removeChild(node);
        }
    }, 6000);
}

export function updateDocumentTitle() {
    let unread = 0;
    store.conversations.forEach(function (conversation) {
        unread += conversation.unread;
    });
    const base = document.body.dataset.appName || "Python Messenger";
    document.title = (unread > 0 ? "(" + unread + ") " : "") + base + " — Messagerie";
}

export function setText(node, text) {
    if (node) {
        node.textContent = text == null ? "" : String(text);
    }
}

/* -------------------------------------------------------------------------- */
/* Responsive panes                                                           */
/* -------------------------------------------------------------------------- */
export function openSidebar() {
    el.sidebar.classList.add("is-open");
    el.sidebarBackdrop.hidden = false;
}

export function closeSidebar() {
    el.sidebar.classList.remove("is-open");
    el.sidebarBackdrop.hidden = true;
}

export function openInfo() {
    el.infoPane.classList.add("is-open");
}

export function closeInfo() {
    el.infoPane.classList.remove("is-open");
}
