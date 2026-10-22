import csv
import datetime
import functools
import hashlib
import json
import os
import sys

sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from shared.formatting import print_student_header
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

HASH_ALGORITHM = "sha1"
MIN_PASSWORD_LENGTH = 8
PERSONAL_SALT = str(VARIANT_NUMBER).zfill(5)

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
USERS_CSV_PATH = os.path.join(DATA_DIR, "users.csv")
LOG_JSON_PATH = os.path.join(DATA_DIR, "log.json")


class ValidationError(Exception):
    pass


def generate_hash(password: str, salt: str = "00000") -> str:

    if not password or not salt:
        raise ValueError("Пароль і сіль не можуть бути порожніми.")

    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            f"Пароль має містити щонайменше {MIN_PASSWORD_LENGTH} символів."
        )

    hasher = hashlib.new(HASH_ALGORITHM)
    hasher.update((password + salt).encode("utf-8"))
    return hasher.hexdigest()


users_to_register = (
    ("ivan.petrenko", "Cyb3rSecure!1"),
    ("olena.kovalchuk", "Str0ngP@ssw0rd"),
    ("admin_sec", "Adm1n#Secure99"),
    ("test_user", "Test@Pass1234"),
    ("network_op", "N3tOpsSafe!"),
    ("guest_read", "GuestR3ad@22"),
    ("dev_lead", "D3vLead$2024"),
    ("auditor01", "Aud1tSecure#"),
    ("short_pw", "sh0rt!"),
    ("empty_pw", ""),
)


def create_user(username, password):
    hash_value = generate_hash(password, PERSONAL_SALT)
    return username, hash_value


def create_users(users_list):
    os.makedirs(DATA_DIR, exist_ok=True)
    created = []
    try:
        with open(
            USERS_CSV_PATH, "w", newline="", encoding="utf-8"
        ) as csv_file:
            writer = csv.writer(csv_file)
            for username, password in users_list:
                try:
                    username, hash_value = create_user(username, password)
                except (ValueError, ValidationError) as exc:
                    print(f"  [Пропущено] {username}: {exc}")
                    continue
                writer.writerow([username, hash_value])
                created.append((username, hash_value))
    except FileNotFoundError as exc:
        print(f"Не знайдено шлях до файлу бази користувачів: {exc}")
    except PermissionError as exc:
        print(f"Немає прав доступу для запису файлу бази користувачів: {exc}")
    except OSError as exc:
        print(f"Помилка запису файлу бази користувачів: {exc}")
    return created


def read_users_db():
    users_db = []
    try:
        with open(USERS_CSV_PATH, newline="", encoding="utf-8") as csv_file:
            reader = csv.reader(csv_file)
            for row in reader:
                if row:
                    users_db.append((row[0], row[1]))
    except FileNotFoundError:
        print("Файл бази користувачів ще не створено.")
    except (OSError, PermissionError) as exc:
        print(f"Помилка читання файлу бази користувачів: {exc}")
    return users_db


def print_users_table(users_db):
    print(f"{'Логін':<20} | Хеш пароля")
    print("-" * 60)
    for username, hash_value in users_db:
        print(f"{username:<20} | {hash_value}")


def _append_log_entry(entry):
    os.makedirs(DATA_DIR, exist_ok=True)

    events = []
    try:
        with open(LOG_JSON_PATH, encoding="utf-8") as log_file:
            events = json.load(log_file)
    except FileNotFoundError:
        events = []
    except json.JSONDecodeError:
        events = []
    except PermissionError as exc:
        print(f"Немає прав доступу для читання log.json: {exc}")
        return
    except OSError as exc:
        print(f"Помилка читання log.json: {exc}")
        return

    events.append(entry)

    try:
        with open(LOG_JSON_PATH, "w", encoding="utf-8") as log_file:
            json.dump(events, log_file, ensure_ascii=False, indent=2)
    except PermissionError as exc:
        print(f"Немає прав доступу для запису log.json: {exc}")
    except OSError as exc:
        print(f"Помилка запису log.json: {exc}")


def log_event(func):

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        username = args[0] if args else kwargs.get("username", "unknown")
        status = "failure"
        try:
            result = func(*args, **kwargs)
            status = "success" if result else "failure"
            return result
        finally:
            entry = {
                "event": "login",
                "user": username,
                "result": status,
                "timestamp": datetime.datetime.now().strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),
                "args": list(args[1:]),
                "kwargs": kwargs,
            }
            _append_log_entry(entry)

    return wrapper


@log_event
def login(username: str, password: str) -> bool:

    if not username or not password:
        raise ValueError("Логін і пароль не можуть бути порожніми.")

    expected_hash = generate_hash(password, PERSONAL_SALT)
    users_db = read_users_db()

    for db_username, db_hash in users_db:
        if db_username == username:
            return db_hash == expected_hash
    return False


def main():
    print_student_header(STUDENT_NAME, GROUP_NAME, VARIANT_NUMBER)
    print(f"Алгоритм: {HASH_ALGORITHM}, min_length: {MIN_PASSWORD_LENGTH}")

    created = create_users(users_to_register)
    print(f"\nСтворено {len(created)} користувачів у файлі:")
    print(f"  {USERS_CSV_PATH}\n")

    users_db = read_users_db()
    print_users_table(users_db)

    print("\nПеревірка автентифікації:")
    test_cases = [
        ("ivan.petrenko", "Cyb3rSecure!1"),
        ("ivan.petrenko", "WrongPassword"),
        ("unknown_user", "Something123"),
        ("olena.kovalchuk", ""),
        ("dev_lead", "sh0rt"),
    ]
    for username, password in test_cases:
        try:
            success = login(username, password)
            outcome = "ALLOW" if success else "DENY"
            print(f"  login({username!r}) -> {outcome}")
        except (ValueError, ValidationError) as exc:
            print(f"  login({username!r}) -> ПОМИЛКА ВАЛІДАЦІЇ: {exc}")
        except (OSError, FileNotFoundError, PermissionError) as exc:
            print(f"  login({username!r}) -> ФАЙЛОВА ПОМИЛКА: {exc}")

    print(f"\nЖурнал подій записано у файл:\n  {LOG_JSON_PATH}")


if __name__ == "__main__":
    main()
