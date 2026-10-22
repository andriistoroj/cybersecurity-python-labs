"""Завдання 1: модель користувача, безпечних сесій та журналу аудиту.

Ієрархія та зв'язки класів:

* ``Admin`` успаковує ``User`` (відношення "is-a");
* ``UserAccount`` містить (композиція, "has-a") ``User``, ``Session``
  та ``AuditLog``;
* ``LogEntry`` - @dataclass для одного запису аудиту.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

PBKDF2_ITERATIONS = 200_000
SALT_SIZE_BYTES = 16
SESSION_TIMEOUT_SEC = 900

# Локальна частина: перша літера латинська, усього 3-64 символи
# (латиниця, цифри, "_"); далі "@" і домен щонайменше з однією крапкою.
EMAIL_PATTERN = re.compile(
    r"[A-Za-z][A-Za-z0-9_]{2,63}@(?:[A-Za-z0-9-]+\.)+[A-Za-z][A-Za-z0-9-]*"
)

ACTION_LOGIN_SUCCESS = "login_success"
ACTION_LOGIN_FAILURE = "login_failure"
ACTION_LOGOUT = "logout"


def _utcnow() -> datetime:
    """Поточний час UTC з часовим поясом."""
    return datetime.now(UTC)


class User:
    """Користувач із безпечним зберіганням пароля (PBKDF2-HMAC-SHA256)."""

    def __init__(
        self,
        username: str,
        email: str,
        role: str,
        active: bool = True,
        password: str | None = None,
    ) -> None:
        self.username = username
        self.email = email  # проходить через setter із валідацією
        self.role = role
        self.active = active
        self.__password_hash: bytes | None = None
        self.__password_salt: bytes | None = None
        if password is not None:
            self.set_password(password)

    @property
    def email(self) -> str:
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        if not isinstance(value, str) or not EMAIL_PATTERN.fullmatch(value):
            raise ValueError(f"Некоректний email: {value!r}")
        self._email = value

    @staticmethod
    def _derive_hash(password: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
        )

    def set_password(self, password: str) -> None:
        """Згенерувати нову сіль і зберегти хеш пароля."""
        if not isinstance(password, str) or not password:
            raise ValueError("Пароль має бути непорожнім рядком")
        salt = os.urandom(SALT_SIZE_BYTES)
        self.__password_salt = salt
        self.__password_hash = self._derive_hash(password, salt)

    def check_password(self, password: str) -> bool:
        """Перевірити пароль у постійний за часом спосіб."""
        if self.__password_hash is None or self.__password_salt is None:
            return False
        candidate = self._derive_hash(password, self.__password_salt)
        return hmac.compare_digest(candidate, self.__password_hash)

    def deactivate(self) -> None:
        self.active = False

    def __str__(self) -> str:
        state = "active" if self.active else "inactive"
        return (
            f"User(username={self.username}, email={self.email}, "
            f"role={self.role}, {state})"
        )


class Admin(User):
    """Адміністратор: користувач з набором дозволів."""

    def __init__(
        self,
        username: str,
        email: str,
        role: str = "admin",
        active: bool = True,
        password: str | None = None,
        permissions: set[str] | None = None,
    ) -> None:
        super().__init__(username, email, role, active, password)
        # нова множина для кожного об'єкта, без змінного типового аргументу
        self.permissions: set[str] = set(permissions) if permissions else set()

    def grant_permission(self, permission: str) -> None:
        self.permissions.add(permission)

    def revoke_permission(self, permission: str) -> None:
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions

    def __str__(self) -> str:
        perms = ", ".join(sorted(self.permissions)) or "none"
        return f"{super().__str__()} permissions=[{perms}]"


class Session:
    """Сеанс користувача; усі позначки часу - UTC із часовим поясом."""

    def __init__(self, ip: str) -> None:
        now = _utcnow()
        self.ip = ip
        self.login_time: datetime = now
        self.last_activity: datetime = now

    def touch(self) -> None:
        self.last_activity = _utcnow()

    def is_active(self, timeout_sec: int) -> bool:
        if timeout_sec <= 0:
            raise ValueError("timeout_sec має бути додатним")
        idle = _utcnow() - self.last_activity
        return idle <= timedelta(seconds=timeout_sec)


@dataclass
class LogEntry:
    """Один запис аудиту: час UTC, користувач, дія."""

    username: str
    action: str
    timestamp: datetime = field(default_factory=_utcnow)


class AuditLog:
    """Журнал аудиту (паролі в записи не потрапляють)."""

    def __init__(self) -> None:
        self.entries: list[LogEntry] = []

    def add_log(self, username: str, action: str) -> None:
        self.entries.append(LogEntry(username=username, action=action))

    def show_all(self) -> None:
        for entry in self.entries:
            stamp = entry.timestamp.strftime("%Y-%m-%d %H:%M:%S")
            print(f"{stamp} UTC | {entry.username:<10} | {entry.action}")


class UserAccount:
    """Обліковий запис: композиція User + Session + AuditLog."""

    _ALLOWED_KEYS: dict[str, type | tuple[type, ...]] = {
        "user": User,
        "session": (Session, type(None)),
        "audit_log": AuditLog,
    }

    def __init__(
        self,
        user: User,
        session: Session | None = None,
        audit_log: AuditLog | None = None,
    ) -> None:
        self.user = user
        self.session = session
        self.audit_log = audit_log if audit_log is not None else AuditLog()

    def login(self, username: str, password: str, ip: str) -> bool:
        ok = (
            username == self.user.username
            and self.user.active
            and self.user.check_password(password)
        )
        if not ok:
            self.audit_log.add_log(username, ACTION_LOGIN_FAILURE)
            return False
        self.session = Session(ip)
        self.session.touch()
        self.audit_log.add_log(username, ACTION_LOGIN_SUCCESS)
        return True

    def is_authenticated(self) -> bool:
        if self.session is None:
            return False
        if not self.session.is_active(SESSION_TIMEOUT_SEC):
            return False  # прострочений сеанс не подовжується
        self.session.touch()
        return True

    def logout(self) -> bool:
        if self.session is None:
            return False
        self.session = None
        self.audit_log.add_log(self.user.username, ACTION_LOGOUT)
        return True

    def __getitem__(self, key: str) -> object:
        if key not in self._ALLOWED_KEYS:
            raise KeyError(key)
        return getattr(self, key)

    def __setitem__(self, key: str, value: object) -> None:
        if key not in self._ALLOWED_KEYS:
            raise KeyError(key)
        if not isinstance(value, self._ALLOWED_KEYS[key]):
            raise TypeError(
                f"Неправильний тип значення для {key!r}: "
                f"{type(value).__name__}"
            )
        setattr(self, key, value)


def run_demo() -> None:
    """Сценарій демонстрації для команди ``python -m labs.lab02.main demo``."""
    print("=== 1. Створення облікового запису ===")
    admin = Admin(
        "alice_admin",
        "alice_admin@example.com",
        password="S3cret!pass",
        permissions={"read"},
    )
    account = UserAccount(admin)
    print(account["user"])

    print("\n=== 2. Вхід: невдалий і успішний ===")
    print("Невдалий вхід :", account.login("alice_admin", "wrong", "10.0.0.5"))
    print(
        "Успішний вхід :",
        account.login("alice_admin", "S3cret!pass", "10.0.0.5"),
    )
    print("Автентифіковано:", account.is_authenticated())

    print("\n=== 3. Зміна email із валідацією ===")
    admin.email = "alice_new@corp.example.org"
    print("Новий email:", admin.email)
    for bad in ("1abc@example.com", "ab@example.com", "alice@localhost"):
        try:
            admin.email = bad
        except ValueError as exc:
            print(f"Відхилено {bad!r}: {exc}")

    print("\n=== 4. Права адміністратора ===")
    admin.grant_permission("manage_users")
    print("manage_users:", admin.has_permission("manage_users"))
    admin.revoke_permission("manage_users")
    print("після revoke:", admin.has_permission("manage_users"))
    print(admin)

    print("\n=== 5. Доступ через [] ===")
    try:
        account["password_hash"]
    except KeyError as exc:
        print("KeyError:", exc)
    try:
        account["user"] = "not a user"
    except TypeError as exc:
        print("TypeError:", exc)

    print("\n=== 6. Завершення сеансу за таймаутом ===")
    assert account.session is not None
    account.session.last_activity -= timedelta(
        seconds=SESSION_TIMEOUT_SEC + 60
    )
    print("Автентифіковано після простою:", account.is_authenticated())

    print("\n=== 7. Новий вхід і вихід ===")
    account.login("alice_admin", "S3cret!pass", "10.0.0.5")
    print("Вихід:", account.logout())
    print("Автентифіковано:", account.is_authenticated())

    print("\n=== 8. Журнал аудиту ===")
    account.audit_log.show_all()
