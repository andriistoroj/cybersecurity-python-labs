from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

UNIT = "score"
VALUE_MIN = 0.0
VALUE_MAX = 10.0
THRESHOLD = 8.0
PAGE_LIMIT_DEFAULT = 20
PAGE_LIMIT_MAX = 100
BULK_MAX = 100

APP_TITLE = "Реєстр вразливостей робочих станцій"
APP_DESCRIPTION = (
    "Сервіс обліку знахідок перевірки робочих станцій. "
    "Категорія визначає тип програмного забезпечення (os, browser, office). "
    f"Поле value містить навчальну оцінку небезпеки в одиницях {UNIT} "
    f"у діапазоні від {VALUE_MIN:g} до {VALUE_MAX:g}. "
    f"Поріг уваги: {THRESHOLD:g}. "
    "Поле status описує стан опрацювання: new, in_progress або done."
)

STUDENT_INFO = {
    "student_name": STUDENT_NAME,
    "group_name": GROUP_NAME,
    "variant_number": VARIANT_NUMBER,
}
