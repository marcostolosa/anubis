"""Hash de senha (Argon2) e tokens de sessao assinados (itsdangerous).

Nenhuma senha em claro toca o disco: guardamos apenas o hash Argon2id. A sessao
e um token assinado (HMAC) com o id do usuario e validade; nao ha estado de
sessao no servidor.
"""

from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

_hasher = PasswordHasher()
_SESSION_SALT = "anubis.portal.session"  # noqa: S105  # salt de dominio, nao e segredo


def hash_password(password: str) -> str:
    """Deriva o hash Argon2id de ``password``."""
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Confere ``password`` contra ``password_hash`` (comparacao constante)."""
    try:
        return _hasher.verify(password_hash, password)
    except (Argon2Error, ValueError):
        return False


def needs_rehash(password_hash: str) -> bool:
    """Indica se o hash deve ser recalculado (parametros Argon2 mudaram)."""
    try:
        return _hasher.check_needs_rehash(password_hash)
    except (Argon2Error, ValueError):
        return False


class SessionTokens:
    """Emite e valida tokens de sessao assinados com a ``secret_key`` do portal."""

    def __init__(self, secret_key: str, max_age: int) -> None:
        self._serializer = URLSafeTimedSerializer(secret_key, salt=_SESSION_SALT)
        self._max_age = max_age

    def issue(self, user_id: str) -> str:
        """Emite um token de sessao para ``user_id``."""
        return self._serializer.dumps({"uid": user_id})

    def read(self, token: str) -> str | None:
        """Devolve o ``user_id`` de um token valido, ou ``None``."""
        try:
            data = self._serializer.loads(token, max_age=self._max_age)
        except (BadSignature, SignatureExpired):
            return None
        uid = data.get("uid") if isinstance(data, dict) else None
        return uid if isinstance(uid, str) else None
