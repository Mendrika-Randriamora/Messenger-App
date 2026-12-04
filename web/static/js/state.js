/* In-memory conversation state. Nothing is persisted: closing the page clears it. */

export const PUBLIC_ID = "public";

export const store = {
    self: null,
    users: new Map(),
    conversations: new Map(),
    activeId: PUBLIC_ID,
    targets: [],
    replyTo: null,
    server: null,
    plan: null,
    connection: "connecting",
    transferPlans: new Map(),
};

export function conversationIdFor(userA, userB) {
    const pair = [String(userA), String(userB)].sort();
    return "dm:" + pair[0] + ":" + pair[1];
}

export function ensurePublicConversation() {
    if (!store.conversations.has(PUBLIC_ID)) {
        store.conversations.set(PUBLIC_ID, {
            id: PUBLIC_ID,
            type: "public",
            peerId: null,
            peerName: null,
            title: "Conversation publique",
            messages: [],
            messageIndex: new Map(),
            unread: 0,
            lastAt: 0,
            createdAt: Date.now(),
        });
    }
    return store.conversations.get(PUBLIC_ID);
}

export function setSelf(user) {
    store.self = user;
    ensurePublicConversation();
}

export function setUsers(users) {
    store.users.clear();
    (users || []).forEach(function (user) {
        if (user && user.id) {
            store.users.set(user.id, user);
        }
    });
    refreshConversationPeerNames();
}

export function addUser(user) {
    if (!user || !user.id) {
        return;
    }
    store.users.set(user.id, user);
    refreshConversationPeerNames();
}

export function removeUser(userId) {
    store.users.delete(userId);
}

export function refreshConversationPeerNames() {
    store.conversations.forEach(function (conversation) {
        if (conversation.type !== "private" || !conversation.peerId) {
            return;
        }
        const peer = store.users.get(conversation.peerId);
        if (peer) {
            conversation.peerName = peer.display_name || peer.username || conversation.peerName;
        }
    });
}

export function ensurePrivateConversation(peerId, peer) {
    if (!peerId || !store.self) {
        return null;
    }
    const id = conversationIdFor(store.self.id, peerId);
    let conversation = store.conversations.get(id);
    const peerName = (peer && (peer.display_name || peer.username)) || "Utilisateur";
    if (conversation) {
        conversation.peerName = peerName;
        return conversation;
    }
    conversation = {
        id: id,
        type: "private",
        peerId: peerId,
        peerName: peerName,
        title: peerName,
        messages: [],
        messageIndex: new Map(),
        unread: 0,
        lastAt: 0,
        createdAt: Date.now(),
    };
    store.conversations.set(id, conversation);
    return conversation;
}

export function conversationForPeer(peerId) {
    if (!peerId || !store.self) {
        return null;
    }
    return store.conversations.get(conversationIdFor(store.self.id, peerId)) || null;
}

function ensureConversationForMessage(message, outgoing) {
    let conversation = store.conversations.get(message.conversation_id);
    if (conversation) {
        return conversation;
    }
    if (message.scope === "public") {
        return ensurePublicConversation();
    }
    const peerId = outgoing
        ? (message.recipient_ids && message.recipient_ids[0])
        : message.sender_id;
    conversation = ensurePrivateConversation(peerId, store.users.get(peerId));
    if (conversation) {
        conversation.id = message.conversation_id;
        store.conversations.delete(conversationIdFor(peerId, store.self.id));
        store.conversations.set(conversation.id, conversation);
    }
    return conversation;
}

export function addMessage(message, options) {
    const opts = options || {};
    const outgoing = typeof opts.outgoing === "boolean"
        ? opts.outgoing
        : (store.self && message.sender_id === store.self.id);
    const conversation = ensureConversationForMessage(message, outgoing);
    if (!conversation) {
        return { conversation: null, message: null, added: false };
    }
    const existing = conversation.messageIndex.get(message.message_id);
    if (existing) {
        existing.pending = Boolean(message.pending);
        return { conversation: conversation, message: existing, added: false };
    }
    const entry = Object.assign({}, message, {
        outgoing: outgoing,
        pending: Boolean(message.pending),
        status: outgoing ? "sent" : null,
        queued: false,
        error: null,
    });
    const timestamp = Date.parse(entry.created_at) || Date.now();
    let index = conversation.messages.length;
    while (index > 0) {
        const previous = conversation.messages[index - 1];
        if ((Date.parse(previous.created_at) || 0) <= timestamp) {
            break;
        }
        index -= 1;
    }
    conversation.messages.splice(index, 0, entry);
    conversation.messageIndex.set(entry.message_id, entry);
    conversation.lastAt = Math.max(conversation.lastAt, timestamp);

    if (!outgoing && (conversation.id !== store.activeId || document.hidden)) {
        conversation.unread += 1;
    }
    return { conversation: conversation, message: entry, added: true, index: index };
}

export function updateMessageStatus(update) {
    const conversation = store.conversations.get(update.conversation_id);
    if (!conversation) {
        return { conversation: null, message: null };
    }
    const message = conversation.messageIndex.get(update.message_id);
    if (!message) {
        return { conversation: conversation, message: null };
    }
    message.status = update.status;
    message.queued = Boolean(update.queued);
    message.error = update.error || null;
    return { conversation: conversation, message: message };
}

export function messageById(messageId) {
    for (const conversation of store.conversations.values()) {
        if (conversation.messageIndex.has(messageId)) {
            return { conversation: conversation, message: conversation.messageIndex.get(messageId) };
        }
    }
    return { conversation: null, message: null };
}

export function setActiveConversation(conversationId) {
    store.activeId = conversationId;
    const conversation = store.conversations.get(conversationId);
    if (conversation) {
        conversation.unread = 0;
    }
}

export function activeConversation() {
    ensurePublicConversation();
    return store.conversations.get(store.activeId) || store.conversations.get(PUBLIC_ID);
}

export function peerForConversation(conversation) {
    if (!conversation || conversation.type !== "private") {
        return null;
    }
    const peer = store.users.get(conversation.peerId);
    if (peer) {
        return peer;
    }
    return {
        id: conversation.peerId,
        display_name: conversation.peerName || "Utilisateur",
        username: conversation.peerName || "Utilisateur",
        ip_address: null,
        local_ip: null,
        capabilities: [],
    };
}

export function sortedConversations() {
    const list = Array.from(store.conversations.values());
    return list.sort(function (left, right) {
        if (left.type === "public") {
            return -1;
        }
        if (right.type === "public") {
            return 1;
        }
        return (right.lastAt || right.createdAt) - (left.lastAt || left.createdAt);
    });
}

export function totalUnread() {
    let total = 0;
    store.conversations.forEach(function (conversation) {
        total += conversation.unread;
    });
    return total;
}

export function filesForConversation(conversation) {
    const files = [];
    const seen = new Set();
    (conversation ? conversation.messages : []).forEach(function (message) {
        if (message.attachment && !seen.has(message.attachment.attachment_id)) {
            seen.add(message.attachment.attachment_id);
            files.push({
                attachment: message.attachment,
                message: message,
            });
        }
    });
    return files;
}

export function rememberTransferPlan(attachmentId, plan) {
    if (attachmentId && plan) {
        store.transferPlans.set(attachmentId, plan);
        store.plan = plan;
    }
}

export function transferPlanFor(attachmentId) {
    return store.transferPlans.get(attachmentId) || null;
}

export function markAllRead() {
    store.conversations.forEach(function (conversation) {
        conversation.unread = 0;
    });
}
