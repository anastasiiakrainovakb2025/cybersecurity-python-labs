"""Завдання 1. Модель користувача, сеансу, аудиту та облікового запису.

Файл містить класи:
    User        - користувач (інкапсуляція, @property, хешування пароля)
    Admin       - адміністратор (НАСЛІДУВАННЯ: Admin "є" User)
    Session     - сеанс роботи (час входу, остання активність)
    AuditRecord - один запис журналу (@dataclass)
    AuditLog    - журнал аудиту
    UserAccount - обліковий запис (КОМПОЗИЦІЯ: "має" User + Session + AuditLog)

Демонстрація винесена у функцію demo() і НЕ запускається при імпорті файлу.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, ClassVar

# ----------------------------------------------------------------------------
# Іменовані константи (не "магічні числа" всередині коду)
# ----------------------------------------------------------------------------
PBKDF2_ITERATIONS = 200_000  # кількість ітерацій PBKDF2: більше = повільніший перебір
SALT_SIZE_BYTES = 16  # довжина випадкової солі у байтах
SESSION_TIMEOUT_SEC = 900  # час життя сеансу без активності: 15 хвилин

# Дії для журналу аудиту
ACTION_LOGIN_SUCCESS = "login_success"
ACTION_LOGIN_FAILURE = "login_failure"
ACTION_LOGOUT = "logout"

# Регулярний вираз для email (спрощена перевірка за умовою завдання):
#   ^[A-Za-z]            - локальна частина починається з латинської літери
#   [A-Za-z0-9_]{2,63}   - далі ще 2-63 символи (разом 3-64): літери, цифри, "_"
#   @                    - символ @
#   [A-Za-z0-9-]+        - перша частина домену
#   (?:\.[A-Za-z0-9-]+)+ - ще принаймні одна частина через крапку (мінімум 1 крапка)
EMAIL_PATTERN = re.compile(
    r"^[A-Za-z][A-Za-z0-9_]{2,63}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
)


# ----------------------------------------------------------------------------
# Клас User
# ----------------------------------------------------------------------------
class User:
    """Користувач системи. Пароль зберігається лише у вигляді хеша та солі."""

    def __init__(
        self,
        username: str,
        email: str,
        role: str,
        password: str,
        active: bool = True,
    ) -> None:
        if not username:
            raise ValueError("Ім'я користувача не може бути порожнім")
        self.username = username
        self.role = role
        self.active = active
        # Присвоєння через властивість запускає перевірку email (див. setter нижче)
        self._email = ""
        self.email = email
        # Два підкреслення на початку = "приватний" атрибут.
        # Python перейменовує їх у _User__password_hash (name mangling),
        # тому ззовні user.__password_hash не спрацює.
        self.__password_hash = b""
        self.__password_salt = b""
        self.set_password(password)

    # --- email як властивість з валідацією ---------------------------------
    @property
    def email(self) -> str:
        """Читання: user.email"""
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        """Запис: user.email = "..." - спочатку перевіряємо формат."""
        if not isinstance(value, str) or not EMAIL_PATTERN.fullmatch(value):
            raise ValueError(f"Некоректний email: {value!r}")
        self._email = value

    # --- робота з паролем -------------------------------------------------
    def _derive_hash(self, password: str, salt: bytes) -> bytes:
        """Обчислює PBKDF2-HMAC-SHA256 від пароля з вказаною сіллю."""
        return hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS,
        )

    def set_password(self, password: str) -> None:
        """Встановлює новий пароль: нова випадкова сіль + хеш. Пароль НЕ зберігається."""
        if not isinstance(password, str) or not password:
            raise ValueError("Пароль має бути непорожнім рядком")
        self.__password_salt = os.urandom(SALT_SIZE_BYTES)
        self.__password_hash = self._derive_hash(password, self.__password_salt)

    def check_password(self, password: str) -> bool:
        """Перевіряє пароль. compare_digest порівнює за сталий час (захист від timing-атак)."""
        if not isinstance(password, str):
            return False
        candidate = self._derive_hash(password, self.__password_salt)
        return hmac.compare_digest(candidate, self.__password_hash)

    def deactivate(self) -> None:
        """Блокує обліковий запис."""
        self.active = False

    def __str__(self) -> str:
        # Пароль, хеш і сіль у рядок НЕ потрапляють
        state = "active" if self.active else "inactive"
        return f"User(username={self.username}, email={self.email}, role={self.role}, {state})"


# ----------------------------------------------------------------------------
# Клас Admin (наслідування)
# ----------------------------------------------------------------------------
class Admin(User):
    """Адміністратор = користувач + набір дозволів (відношення "Is-A")."""

    def __init__(
        self,
        username: str,
        email: str,
        password: str,
        permissions: Iterable[str] | None = None,
        active: bool = True,
    ) -> None:
        # super() викликає конструктор User, щоб не дублювати код
        super().__init__(username, email, "admin", password, active)
        # Змінювану колекцію НЕ можна ставити типовим аргументом (def f(p=set())),
        # бо вона була б спільною для всіх об'єктів. Тому типовий None і створення тут.
        self.permissions: set[str] = set(permissions) if permissions else set()

    def grant_permission(self, permission: str) -> None:
        """Додає дозвіл."""
        if not isinstance(permission, str) or not permission:
            raise ValueError("Дозвіл має бути непорожнім рядком")
        self.permissions.add(permission)

    def revoke_permission(self, permission: str) -> None:
        """Забирає дозвіл (discard не падає, якщо дозволу не було)."""
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        """Чи є такий дозвіл."""
        return permission in self.permissions

    def __str__(self) -> str:
        # Перевизначення __str__: до рядка User додаємо права
        perms = ", ".join(sorted(self.permissions)) or "none"
        return f"Admin(username={self.username}, email={self.email}, permissions=[{perms}])"


# ----------------------------------------------------------------------------
# Клас Session
# ----------------------------------------------------------------------------
class Session:
    """Сеанс роботи. Весь час - UTC із часовим поясом, щоб не плутатися з локальним."""

    def __init__(
        self,
        ip: str,
        login_time: datetime | None = None,
        last_activity: datetime | None = None,
    ) -> None:
        now = datetime.now(timezone.utc)
        self.ip = ip
        self.login_time = login_time or now
        self.last_activity = last_activity or self.login_time

    def touch(self) -> None:
        """Оновлює час останньої активності."""
        self.last_activity = datetime.now(timezone.utc)

    def is_active(self, timeout_sec: int) -> bool:
        """True, якщо з останньої активності минуло не більше timeout_sec секунд."""
        if timeout_sec <= 0:
            raise ValueError("timeout_sec має бути додатним числом")
        idle: timedelta = datetime.now(timezone.utc) - self.last_activity
        return idle <= timedelta(seconds=timeout_sec)


# ----------------------------------------------------------------------------
# AuditRecord (@dataclass) та AuditLog
# ----------------------------------------------------------------------------
@dataclass(frozen=True)
class AuditRecord:
    """Один запис аудиту.

    @dataclass сам згенерує __init__, __repr__ та __eq__ за списком полів,
    тому не потрібно писати їх вручну. frozen=True - запис не можна змінити
    після створення (для журналу аудиту це важливо).
    """

    timestamp: datetime
    username: str
    action: str

    def __str__(self) -> str:
        return (
            f"{self.timestamp:%Y-%m-%d %H:%M:%S} UTC | {self.username} | {self.action}"
        )


class AuditLog:
    """Журнал аудиту: список записів AuditRecord."""

    def __init__(self) -> None:
        self._records: list[AuditRecord] = []

    @property
    def records(self) -> list[AuditRecord]:
        """Копія списку, щоб ззовні не можна було змінити журнал."""
        return list(self._records)

    def add_log(self, username: str, action: str) -> None:
        """Додає запис. Пароль у журнал не передається."""
        self._records.append(AuditRecord(datetime.now(timezone.utc), username, action))

    def show_all(self) -> None:
        """Друкує всі записи."""
        if not self._records:
            print("(журнал порожній)")
        for record in self._records:
            print(record)


# ----------------------------------------------------------------------------
# UserAccount (композиція + спеціальні методи)
# ----------------------------------------------------------------------------
    """Обліковий запис = User + Session + AuditLog (відношення "Has-A")."""

    # Які ключі дозволені в account[...] і які типи значень приймаємо.
    # Хеш і сіль пароля сюди навмисно НЕ входять.


class UserAccount:
    _ALLOWED_KEYS: ClassVar[dict[str, tuple[type, ...]]] = {
        "user": (User,),
        "session": (Session, type(None)),
        "audit_log": (AuditLog,),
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
        """Перевіряє дані користувача та створює сеанс після успішного входу."""
        success = (
            self.user.active
            and username == self.user.username
            and self.user.check_password(password)
        )
        if not success:
            self.audit_log.add_log(username, ACTION_LOGIN_FAILURE)
            return False

        self.session = Session(ip)
        self.session.touch()
        self.audit_log.add_log(username, ACTION_LOGIN_SUCCESS)
        return True

    def is_authenticated(self) -> bool:
        """Перевіряє, чи існує активний сеанс."""
        return self.session is not None and self.session.is_active(SESSION_TIMEOUT_SEC)

    def logout(self) -> bool:
        """Завершує сеанс і записує подію в журнал."""
        if self.session is None:
            return False

        self.audit_log.add_log(self.user.username, ACTION_LOGOUT)
        self.session = None
        return True

    def __getitem__(self, key: str) -> Any:
        if key not in self._ALLOWED_KEYS:
            raise KeyError(key)
        return getattr(self, key)

    def __setitem__(self, key: str, value: Any) -> None:
        if key not in self._ALLOWED_KEYS:
            raise KeyError(key)
        if not isinstance(value, self._ALLOWED_KEYS[key]):
            raise TypeError(f"Невірний тип для {key!r}: {type(value).__name__}")
        setattr(self, key, value)


# ----------------------------------------------------------------------------
# Демонстрація (викликається з main.py командою "demo")
# ----------------------------------------------------------------------------
def demo() -> None:
    """Показує роботу всіх класів."""
    print("=== 1. Створення користувача та облікового запису ===")
    user = User("alice", "alice_01@example.com", "user", "S3cret-pass!")
    account = UserAccount(user)
    print(account["user"])

    print("\n=== 2. Невдалий і успішний вхід ===")
    print("Невірний пароль  ->", account.login("alice", "wrong-password", "10.0.0.5"))
    print("Автентифікований ->", account.is_authenticated())
    print("Вірний пароль    ->", account.login("alice", "S3cret-pass!", "10.0.0.5"))
    print("Автентифікований ->", account.is_authenticated())

    print("\n=== 3. Зміна email із валідацією ===")
    user.email = "alice_new@example.com"
    print("Новий email:", user.email)
    for bad_email in ("1abc@example.com", "ab@example.com", "alice@localhost"):
        try:
            user.email = bad_email
        except ValueError as error:
            print("Відхилено:", error)

    print("\n=== 4. Права адміністратора ===")
    admin = Admin("root_admin", "root_admin@example.com", "Adm1n-pass!", {"read_logs"})
    admin.grant_permission("manage_users")
    print(admin)
    print("manage_users?", admin.has_permission("manage_users"))
    admin.revoke_permission("manage_users")
    print("manage_users після revoke?", admin.has_permission("manage_users"))
    print(admin)

    new_admin = Admin("sec_admin", "sec_admin@example.com", "N3w-adm1n!")
   
    new_admin.grant_permission("delete_users")
     
    print(new_admin)

    print("\n=== 5. Завершення сеансу за таймаутом ===")
    # Імітуємо, що остання активність була давно (довше за SESSION_TIMEOUT_SEC)
    account["session"].last_activity -= timedelta(seconds=SESSION_TIMEOUT_SEC + 1)
    print("Автентифікований після простою ->", account.is_authenticated())

    print("\n=== 6. Новий вхід і вихід із системи ===")
    account.login("alice", "S3cret-pass!", "10.0.0.5")
    print("Автентифікований ->", account.is_authenticated())
    account.logout()
    print("Автентифікований після logout ->", account.is_authenticated())

    print("\n=== 7. Захист доступу через account[...] ===")
    for key in ("password_hash", "__password_salt"):
        try:
            _ = account[key]
        except KeyError as error:
            print(f"KeyError: ключ {error} недоступний")
    try:
        account["user"] = "not a user"
    except TypeError as error:
        print("TypeError:", error)

    print("\n=== 8. Журнал аудиту ===")
    account.audit_log.show_all()
