/* Messenger orchestration: session bootstrap, Socket.IO wiring and UI actions. */

import {
    api,
    getCurrentSession,
    logout as logoutRequest,
    refreshUsers,
    uploadFile,
} from "./api.js";
import {
    store,
    PUBLIC_ID,
    activeConversation,
    addMessage,
    addUser,
    ensurePrivateConversation,
    ensurePublicConversation,
    markAllRead,
    messageById,
    peerForConversation,
    rememberTransferPlan,
    removeUser,
    setActiveConversation,
    setSelf,
    setUsers,
    sortedConversations,
    updateMessageStatus,
} from "./state.js";
import {
    appendMessageToView,
    closeInfo,
    closeSidebar,
    el,
    initDom,
    openInfo,
    openSidebar,
    renderCharCount,
    renderChatHeader,
    renderConnection,
    renderConversations,
    renderInfo,
    renderMessages,
    renderMultiTargets,
    renderReplyPreview,
    renderSelf,
    renderTransferInfo,
    renderUpload,
    renderUserSelectList,
    renderUsers,
    scrollToMessage,
    toast,
    updateDocumentTitle,
    updateMessageView,
} from "./ui.js";

const IDENTITY_KEY = "pm.identityToken";
const MAX_MESSAGE_LENGTH = Number(
    (document.querySelector('meta[name="pm-max-message-length"]') || {}).content || 8000
);
const MAX_FILE_SIZE_MB = Number(
    (document.querySelector('meta[name="pm-max-file-size-mb"]') || {}).content || 100
);
const MAX_RECIPIENTS = Number(
    (document.querySelector('meta[name="pm-max-recipients"]') || {}).content || 50
);

let socket = null;
let currentUpload = null;
let sessionReplaced = false;
let selectedUserIds = new Set();
let multiModal = null;

/* -------------------------------------------------------------------------- */
/* Utilities                                                                  */
/* -------------------------------------------------------------------------- */
function readIdentityToken() {
    try {
        return window.localStorage.getItem(IDENTITY_KEY) || null;
    } catch (error) {
        return null;
    }
}

function clearIdentityToken() {
    try {
        window.localStorage.removeItem(IDENTITY_KEY);
    } catch (error) {
        /* ignore */
    }
}

function clientRef() {
    if (window.crypto && typeof window.crypto.randomUUID === "function") {
        return window.crypto.randomUUID();
    }
    return "ref-" + Date.now() + "-" + Math.random().toString(16).slice(2);
}

function browserCapabilities() {
    const caps = ["websocket", "http"];
    if (window.location.protocol === "https:") {
        caps.push("https");
    }
    return caps;
}

function isMobile() {
    return window.matchMedia("(max-width: 767px)").matches;
}

function setBackdrop(visible) {
    if (el.sidebarBackdrop) {
        el.sidebarBackdrop.hidden = !visible;
    }
}

function showBackdropIfNeeded() {
    if (el.sidebar.classList.contains("is-open") || el.infoPane.classList.contains("is-open")) {
        setBackdrop(true);
    }
}

function closeAllPanes() {
    closeSidebar();
    closeInfo();
    setBackdrop(false);
}

/* -------------------------------------------------------------------------- */
/* Session bootstrap                                                          */
/* -------------------------------------------------------------------------- */
async function bootstrap() {
    initDom();
    ensurePublicConversation();
    bindUiEvents();
    renderConnection("connecting");

    let session;
    try {
        session = await getCurrentSession();
    } catch (error) {
        if (error.status === 401) {
            window.location.replace("/");
            return;
        }
        toast("Impossible de charger la session : " + error.message, "error");
        renderConnection("offline");
        return;
    }

    store.server = session.server || null;
    store.plan = session.protocol_plan || null;
    setSelf(session.user);
    setUsers(session.users || []);
    renderSelf(store.self);
    renderChatHeader();
    renderMessages();
    renderConversations();
    renderUsers();
    renderInfo();
    renderTransferInfo();
    renderConnection("connecting");

    connectSocket();
}

function connectSocket() {
    if (!window.io) {
        toast("Le client Socket.IO n'a pas pu être chargé.", "error");
        renderConnection("offline");
        return;
    }
    socket = window.io({
        auth: {
            identity_token: readIdentityToken(),
            capabilities: browserCapabilities(),
        },
        withCredentials: true,
        reconnection: true,
        reconnectionAttempts: Infinity,
        reconnectionDelay: 800,
        reconnectionDelayMax: 5000,
        timeout: 12000,
        transports: ["websocket", "polling"],
    });

    socket.on("connect", function () {
        renderConnection("online");
    });

    socket.on("disconnect", function (reason) {
        if (sessionReplaced) {
            return;
        }
        renderConnection(reason === "io server disconnect" ? "offline" : "reconnecting");
        if (reason === "io server disconnect") {
            toast("La connexion a été fermée par le serveur.", "warning");
        }
    });

    socket.io.on("reconnect_attempt", function () {
        if (!sessionReplaced) {
            renderConnection("reconnecting");
        }
    });

    socket.on("connect_error", function (error) {
        const message = String((error && error.message) || "");
        if (/authentication_required|origin_not_allowed|identity_mismatch|too_many_connections/i.test(message)) {
            if (/identity_mismatch/i.test(message)) {
                clearIdentityToken();
            }
            window.location.replace("/");
            return;
        }
        renderConnection("reconnecting");
        toast("Connexion au serveur impossible. Nouvelle tentative…", "warning");
    });

    socket.on("session:ready", handleSessionReady);
    socket.on("session:replaced", handleSessionReplaced);
    socket.on("user:joined", function (payload) {
        if (!payload || !payload.user) {
            return;
        }
        addUser(payload.user);
        renderUsers();
        renderConversations();
        renderChatHeader();
        renderInfo();
        renderUserSelectList(
            el.newConversationSearch ? el.newConversationSearch.value : "",
            selectedUserIds
        );
    });
    socket.on("user:left", function (payload) {
        if (!payload || !payload.user_id) {
            return;
        }
        removeUser(payload.user_id);
        renderUsers();
        renderConversations();
        renderChatHeader();
        renderInfo();
        renderUserSelectList(
            el.newConversationSearch ? el.newConversationSearch.value : "",
            selectedUserIds
        );
    });
    socket.on("message:new", handleNewMessage);
    socket.on("message:status", handleMessageStatus);
    socket.on("message:error", function (payload) {
        const message = payload && payload.message ? payload.message : "Le message n'a pas pu être envoyé.";
        toast(message, "error");
    });
    socket.on("queue:delivered", function (payload) {
        const count = payload && payload.count ? payload.count : 0;
        if (count > 0) {
            toast(count + " message(s) en attente ont été remis.", "success");
        }
    });
    socket.on("protocol:plan", function (payload) {
        if (payload && payload.plan) {
            store.plan = payload.plan;
            renderTransferInfo();
            renderInfo();
        }
    });
    socket.on("transfer:cancelled", function () {
        toast("Transfert annulé.", "warning");
    });
}

function handleSessionReady(payload) {
    if (!payload || !payload.user) {
        return;
    }
    store.server = payload.server || store.server;
    store.plan = payload.protocol_plan || store.plan;
    setSelf(payload.user);
    setUsers(payload.users || []);
    ensurePublicConversation();

    if (store.activeId && !store.conversations.has(store.activeId)) {
        setActiveConversation(PUBLIC_ID);
    }

    renderSelf(store.self);
    renderConnection("online");
    renderChatHeader();
    renderMessages();
    renderConversations();
    renderUsers();
    renderInfo();
    renderTransferInfo();
    renderMultiTargets(store.targets);
    if (payload.pending_count > 0) {
        toast(
            payload.pending_count + " message(s) en attente pour votre identité. Remise en cours…",
            "info"
        );
    }
}

function handleSessionReplaced(payload) {
    sessionReplaced = true;
    renderConnection("offline");
    toast(
        (payload && payload.reason) || "Cette identité a été reprise dans un autre onglet.",
        "warning"
    );
    if (socket) {
        socket.disconnect();
    }
    el.messageInput.disabled = true;
    el.sendButton.disabled = true;
    el.attachButton.disabled = true;
}

/* -------------------------------------------------------------------------- */
/* Messages                                                                   */
/* -------------------------------------------------------------------------- */
function handleNewMessage(payload) {
    if (!payload || !payload.message) {
        return;
    }
    const message = payload.message;
    const result = addMessage(message, {
        outgoing: Boolean(payload.outgoing) || (store.self && message.sender_id === store.self.id),
    });
    if (!result.added) {
        return;
    }

    if (result.conversation.id === store.activeId) {
        if (result.index === result.conversation.messages.length - 1) {
            appendMessageToView(result.message);
        } else {
            renderMessages();
        }
    }

    const incomingPrivate = message.scope === "private" &&
        store.self && message.sender_id !== store.self.id;
    if (incomingPrivate && socket && socket.connected) {
        socket.emit("message:ack", { message_id: message.message_id });
    }

    renderConversations();
    renderInfo();
    renderTransferInfo();
    updateDocumentTitle();

    if (result.conversation.id === store.activeId && document.visibilityState === "visible") {
        result.conversation.unread = 0;
        renderConversations();
    }
}

function handleMessageStatus(update) {
    if (!update || !update.message_id) {
        return;
    }
    const result = updateMessageStatus(update);
    if (result.message && result.conversation && result.conversation.id === store.activeId) {
        updateMessageView(result.message);
    }
    if (update.status === "failed") {
        toast(update.error || "La distribution du message a échoué.", "error");
    }
    renderConversations();
}

/* -------------------------------------------------------------------------- */
/* Conversations                                                              */
/* -------------------------------------------------------------------------- */
function openConversation(conversationId) {
    const conversation = store.conversations.get(conversationId);
    if (!conversation) {
        return;
    }
    setActiveConversation(conversationId);
    store.targets = conversation.type === "private" ? [conversation.peerId] : [];
    store.replyTo = null;
    renderReplyPreview(null);
    renderMultiTargets(store.targets);
    renderChatHeader();
    renderMessages();
    renderConversations();
    renderInfo();
    renderTransferInfo();
    updateDocumentTitle();
    if (isMobile()) {
        closeSidebar();
        setBackdrop(false);
    }
    el.messageInput.focus();
}

function openUserConversation(userId) {
    const peer = store.users.get(userId);
    const conversation = ensurePrivateConversation(userId, peer);
    if (conversation) {
        openConversation(conversation.id);
    }
}

function markActiveRead() {
    const conversation = activeConversation();
    if (!conversation) {
        return;
    }
    conversation.unread = 0;
    renderConversations();
    updateDocumentTitle();
}

/* -------------------------------------------------------------------------- */
/* Composer                                                                   */
/* -------------------------------------------------------------------------- */
function resizeComposer() {
    el.messageInput.style.height = "auto";
    el.messageInput.style.height = Math.min(el.messageInput.scrollHeight, 144) + "px";
}

function currentSendContext() {
    const conversation = activeConversation();
    if (!conversation) {
        return null;
    }
    if (conversation.type === "public") {
        return { scope: "public", recipientIds: [] };
    }
    let targets = store.targets.filter(function (userId) {
        return store.self && userId !== store.self.id;
    });
    if (!targets.length && conversation.peerId) {
        targets = [conversation.peerId];
    }
    if (targets.length > MAX_RECIPIENTS) {
        targets = targets.slice(0, MAX_RECIPIENTS);
    }
    if (!targets.length) {
        return null;
    }
    return { scope: "private", recipientIds: targets };
}

function sendMessage() {
    if (sessionReplaced) {
        toast("Cette session a été reprise dans un autre onglet.", "warning");
        return;
    }
    if (!socket || !socket.connected) {
        toast("Vous n'êtes pas connecté au serveur.", "error");
        return;
    }
    const body = (el.messageInput.value || "").trim();
    if (!body) {
        return;
    }
    if (body.length > MAX_MESSAGE_LENGTH) {
        toast("Le message dépasse la limite de " + MAX_MESSAGE_LENGTH + " caractères.", "error");
        return;
    }
    const context = currentSendContext();
    if (!context) {
        toast("Sélectionnez un destinataire.", "error");
        return;
    }
    socket.emit("message:send", {
        client_ref: clientRef(),
        scope: context.scope,
        recipient_ids: context.recipientIds,
        body: body,
        reply_to: store.replyTo,
    });
    el.messageInput.value = "";
    resizeComposer();
    renderCharCount(0, MAX_MESSAGE_LENGTH);
    store.replyTo = null;
    renderReplyPreview(null);
    el.messageInput.focus();
}

function startReply(messageId) {
    const found = messageById(messageId);
    if (!found.message) {
        return;
    }
    const message = found.message;
    const excerpt = message.body || (message.attachment ? "Fichier : " + message.attachment.filename : "Message");
    store.replyTo = {
        message_id: message.message_id,
        author_name: message.sender_name,
        excerpt: excerpt.slice(0, 200),
    };
    if (found.conversation.type === "private" && found.conversation.peerId) {
        store.targets = [found.conversation.peerId];
        renderMultiTargets(store.targets);
    }
    renderReplyPreview(store.replyTo);
    renderChatHeader();
    el.messageInput.focus();
}

/* -------------------------------------------------------------------------- */
/* Files                                                                      */
/* -------------------------------------------------------------------------- */
function startUpload(file) {
    if (currentUpload) {
        toast("Un transfert est déjà en cours.", "warning");
        return;
    }
    if (sessionReplaced) {
        toast("Cette session a été reprise dans un autre onglet.", "warning");
        return;
    }
    if (!file || !file.size) {
        toast("Le fichier est vide.", "error");
        return;
    }
    if (file.size > MAX_FILE_SIZE_MB * 1024 * 1024) {
        toast("Fichier trop volumineux (maximum " + MAX_FILE_SIZE_MB + " Mo).", "error");
        return;
    }
    if (!socket || !socket.connected) {
        toast("Vous n'êtes pas connecté au serveur.", "error");
        return;
    }
    const context = currentSendContext();
    if (!context) {
        toast("Sélectionnez un destinataire.", "error");
        return;
    }
    const caption = (el.messageInput.value || "").trim();
    const reply = store.replyTo ? Object.assign({}, store.replyTo) : null;

    const controller = uploadFile(file, {
        onProgress: function (loaded, total) {
            renderUpload({
                filename: file.name,
                percent: total > 0 ? (loaded / total) * 100 : 0,
                phase: "uploading",
            });
        },
    });
    currentUpload = { controller: controller, filename: file.name };
    el.attachButton.disabled = true;
    renderUpload({ filename: file.name, percent: 0, phase: "uploading" });

    controller.promise.then(function (data) {
        if (!data || !data.attachment) {
            throw new Error("Réponse de transfert invalide.");
        }
        rememberTransferPlan(data.attachment.attachment_id, data.transfer_plan);
        store.plan = data.transfer_plan || store.plan;
        renderTransferInfo();
        renderInfo();
        renderUpload({ filename: file.name, percent: 100, phase: "sharing" });
        if (!socket || !socket.connected) {
            toast("Fichier stocké mais non partagé : connexion perdue. Il sera supprimé à expiration.", "error");
            return;
        }
        socket.emit("file:share", {
            client_ref: clientRef(),
            scope: context.scope,
            recipient_ids: context.recipientIds,
            attachment_id: data.attachment.attachment_id,
            caption: caption,
            reply_to: reply,
        });
        if ((el.messageInput.value || "").trim() === caption) {
            el.messageInput.value = "";
            resizeComposer();
            renderCharCount(0, MAX_MESSAGE_LENGTH);
        }
        if (store.replyTo && reply && store.replyTo.message_id === reply.message_id) {
            store.replyTo = null;
            renderReplyPreview(null);
        }
        const mode = data.transfer_plan && data.transfer_plan.selection
            ? data.transfer_plan.selection.protocol.toUpperCase() + " (" +
                data.transfer_plan.selection.mode + ")"
            : "HTTP";
        toast("Fichier partagé via " + mode + ".", "success");
    }).catch(function (error) {
        if (error && error.aborted) {
            toast("Transfert annulé. Aucun fichier n'a été partagé.", "warning");
        } else {
            toast((error && error.message) || "Le transfert a échoué.", "error");
        }
    }).finally(function () {
        currentUpload = null;
        el.attachButton.disabled = false;
        renderUpload(null);
        el.fileInput.value = "";
    });
}

/* -------------------------------------------------------------------------- */
/* UI events                                                                  */
/* -------------------------------------------------------------------------- */
function bindUiEvents() {
    bindPanes();
    bindSidebar();
    bindComposer();
    bindUpload();
    bindMessages();
    bindModal();
    bindThemeAndSession();
    bindWindowEvents();
}

function bindPanes() {
    el.openSidebarButton.addEventListener("click", function () {
        openSidebar();
        setBackdrop(true);
    });
    el.sidebarBackdrop.addEventListener("click", closeAllPanes);
    el.toggleInfoButton.addEventListener("click", function () {
        if (el.infoPane.classList.contains("is-open")) {
            closeInfo();
            setBackdrop(el.sidebar.classList.contains("is-open"));
        } else {
            openInfo();
            setBackdrop(true);
        }
        renderInfo();
    });
    el.closeInfoButton.addEventListener("click", function () {
        closeInfo();
        setBackdrop(el.sidebar.classList.contains("is-open"));
    });
}

function bindSidebar() {
    el.conversationList.addEventListener("click", function (event) {
        const row = event.target.closest("[data-conversation-id]");
        if (row) {
            openConversation(row.dataset.conversationId);
        }
    });
    el.userList.addEventListener("click", function (event) {
        const row = event.target.closest("[data-user-id]");
        if (row) {
            openUserConversation(row.dataset.userId);
        }
    });
    el.newConversationButton.addEventListener("click", function () {
        selectedUserIds = new Set();
        if (el.newConversationSearch) {
            el.newConversationSearch.value = "";
        }
        renderUserSelectList("", selectedUserIds);
        updateSelectedCount();
        if (!multiModal) {
            multiModal = window.bootstrap.Modal.getOrCreateInstance(el.newConversationModal);
        }
        multiModal.show();
    });
    el.refreshUsersButton.addEventListener("click", async function () {
        try {
            const data = await refreshUsers();
            setUsers(data.users || []);
            renderUsers();
            renderConversations();
            renderChatHeader();
            renderInfo();
            renderUserSelectList(el.newConversationSearch.value, selectedUserIds);
            toast("Liste des utilisateurs actualisée.", "success");
        } catch (error) {
            toast(error.message || "Actualisation impossible.", "error");
        }
    });
}

function bindComposer() {
    el.composerForm.addEventListener("submit", function (event) {
        event.preventDefault();
        sendMessage();
    });
    el.messageInput.addEventListener("input", function () {
        renderCharCount(el.messageInput.value.length, MAX_MESSAGE_LENGTH);
        resizeComposer();
    });
    el.messageInput.addEventListener("keydown", function (event) {
        if (event.key === "Enter" && !event.shiftKey) {
            event.preventDefault();
            sendMessage();
        }
        if (event.key === "Escape") {
            store.replyTo = null;
            renderReplyPreview(null);
        }
    });
    el.cancelReplyButton.addEventListener("click", function () {
        store.replyTo = null;
        renderReplyPreview(null);
    });
    el.clearTargetsButton.addEventListener("click", function () {
        const conversation = activeConversation();
        store.targets = conversation.type === "private" && conversation.peerId
            ? [conversation.peerId]
            : [];
        renderMultiTargets(store.targets);
        renderChatHeader();
    });
}

function bindUpload() {
    el.attachButton.addEventListener("click", function () {
        el.fileInput.click();
    });
    el.fileInput.addEventListener("change", function () {
        const file = el.fileInput.files && el.fileInput.files[0];
        if (file) {
            startUpload(file);
        }
    });
    el.cancelUploadButton.addEventListener("click", function () {
        if (currentUpload) {
            currentUpload.controller.abort();
        }
    });
}

function bindMessages() {
    el.messages.addEventListener("click", function (event) {
        const reply = event.target.closest('[data-action="reply"]');
        if (reply) {
            startReply(reply.dataset.messageId);
            return;
        }
        const jump = event.target.closest('[data-action="jump"]');
        if (jump) {
            scrollToMessage(jump.dataset.targetMessage);
        }
    });
}

function updateSelectedCount() {
    if (!el.selectedCount) {
        return;
    }
    const count = selectedUserIds.size;
    el.selectedCount.textContent = count + " destinataire" + (count > 1 ? "s" : "") + " sélectionné" + (count > 1 ? "s" : "");
}

function bindModal() {
    el.newConversationSearch.addEventListener("input", function () {
        renderUserSelectList(el.newConversationSearch.value, selectedUserIds);
    });
    el.userSelectList.addEventListener("change", function (event) {
        const checkbox = event.target.closest("[data-user-select]");
        if (!checkbox) {
            return;
        }
        if (checkbox.checked) {
            selectedUserIds.add(checkbox.value);
        } else {
            selectedUserIds.delete(checkbox.value);
        }
        updateSelectedCount();
    });
    el.startConversationsButton.addEventListener("click", function () {
        const ids = Array.from(selectedUserIds).filter(function (userId) {
            return store.users.has(userId);
        });
        if (!ids.length) {
            toast("Sélectionnez au moins un utilisateur.", "error");
            return;
        }
        const conversations = ids.map(function (userId) {
            return ensurePrivateConversation(userId, store.users.get(userId));
        }).filter(Boolean);
        if (!conversations.length) {
            return;
        }
        store.targets = ids;
        if (multiModal) {
            multiModal.hide();
        }
        openConversation(conversations[0].id);
        store.targets = ids;
        renderMultiTargets(store.targets);
        renderChatHeader();
        if (ids.length > 1) {
            toast(ids.length + " conversations individuelles ouvertes. Le prochain message sera envoyé séparément à chacune.", "info");
        }
    });
}

function bindThemeAndSession() {
    el.themeToggle.addEventListener("click", function () {
        const current = document.documentElement.getAttribute("data-bs-theme") === "dark" ? "dark" : "light";
        const next = current === "dark" ? "light" : "dark";
        document.documentElement.setAttribute("data-bs-theme", next);
        try {
            window.localStorage.setItem("pm.theme", next);
        } catch (error) {
            /* ignore */
        }
    });
    el.logoutButton.addEventListener("click", async function () {
        try {
            await logoutRequest();
        } catch (error) {
            /* Session may already be expired. */
        }
        clearIdentityToken();
        sessionReplaced = true;
        if (socket) {
            socket.disconnect();
        }
        window.location.assign("/");
    });
}

function bindWindowEvents() {
    window.addEventListener("focus", markActiveRead);
    document.addEventListener("visibilitychange", function () {
        if (document.visibilityState === "visible") {
            markActiveRead();
        }
    });
    window.addEventListener("resize", function () {
        if (!isMobile()) {
            closeSidebar();
        }
        if (window.innerWidth > 1200) {
            closeInfo();
        }
        setBackdrop(false);
    });
    window.addEventListener("beforeunload", function () {
        if (currentUpload) {
            currentUpload.controller.abort();
        }
    });
}

/* -------------------------------------------------------------------------- */
document.addEventListener("DOMContentLoaded", bootstrap);
