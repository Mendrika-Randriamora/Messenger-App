"""Conversation identifiers.

A private conversation is always a 1:1 conversation.  Its id is derived from
the two stable user identities so both sides compute the same value and a
multi-recipient send never creates a group conversation.

The formula is intentionally simple (sorted ids, no hash) so the browser can
compute it synchronously before the first message exists.  Conversation ids are
UI keys only and never used for authorization.
"""

from __future__ import annotations

from config.constants import PUBLIC_CONVERSATION_ID


class ConversationIdFactory:
    @staticmethod
    def public() -> str:
        return PUBLIC_CONVERSATION_ID

    @staticmethod
    def private(user_a: str, user_b: str) -> str:
        first, second = sorted((str(user_a), str(user_b)))
        return f"dm:{first}:{second}"

    @classmethod
    def between(cls, user_a: str, user_b: str) -> str:
        return cls.private(user_a, user_b)
