# -*- coding: utf-8 -*-
"""Адрес, который только похож на задуманный: русская «а» среди латинских букв
и промах на одну клавишу в имени крупного почтовика.

Здесь только подсказки. Проверяется всегда ровно тот адрес, который загрузил
владелец: исправить его молча значило бы вынести приговор чужому ящику.
"""
__all__ = ["unmix_address", "one_step_apart", "near_provider", "same_domain",
           "suggestion_text"]

# Пары, неразличимые на глаз. Строчные «в», «н», «т», «м» на латиницу не
# похожи и сюда не входят: из слова «тест» получилась бы чепуха.
_TWINS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "к": "k", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ԛ": "q",
    "ԝ": "w", "ӏ": "l",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "У": "Y", "Х": "X", "І": "I", "Ј": "J",
    "Ѕ": "S",
    "ο": "o", "α": "a", "ρ": "p", "ν": "v", "ι": "i", "κ": "k",
}

# Почтовики с именем от пяти букв: у коротких (aol, gmx, live, mail) в одном
# шаге стоит слишком много чужих настоящих доменов.
_GIANTS = ("gmail.com", "googlemail.com", "yahoo.com", "hotmail.com",
           "outlook.com", "icloud.com", "protonmail.com", "comcast.net",
           "yandex.ru", "rambler.ru")


def _to_latin(text):
    """Латинский двойник строки или None, если дело не в похожих буквах."""
    out = []
    changed = False
    for ch in text:
        if ch.isascii():
            out.append(ch)
        elif ch in _TWINS:
            out.append(_TWINS[ch])
            changed = True
        else:
            return None
    return "".join(out) if changed else None


def _has_latin(text):
    return any(ch.isascii() and ch.isalpha() for ch in text)


def _readable(label):
    if not label.lower().startswith("xn--"):
        return label
    try:
        return label[4:].encode("ascii").decode("punycode")
    except (UnicodeError, ValueError):
        return label


def unmix_address(email, known=()):
    """Адрес, где смешаны алфавиты, → тот же адрес латиницей, иначе None.

    Имя целиком на кириллице смешением не считается: «почта.рф» — настоящий
    домен. Исключение — целиком подменённое имя, которое латиницей совпадает с
    известным почтовиком.
    """
    if not isinstance(email, str) or email.count("@") != 1:
        return None
    local, _, domain = email.partition("@")
    changed = False

    twin = _to_latin(local) if _has_latin(local) else None
    if twin:
        local, changed = twin, True

    labels = [_readable(label) for label in domain.strip().rstrip(".").split(".")]
    twins = [_to_latin(label) for label in labels]
    fixed = [twin if twin and _has_latin(label) else label
             for label, twin in zip(labels, twins)]
    whole = ".".join(twin or label for label, twin in zip(labels, twins)).lower()
    if whole in known and whole != ".".join(labels).lower():
        fixed = whole.split(".")
    if fixed != labels:
        changed = True
    if not changed:
        return None
    result = "%s@%s" % (local, ".".join(fixed) if fixed != labels else domain)
    return result if result.isascii() else None


def same_domain(one, other):
    return (str(one).rpartition("@")[2].strip().lower()
            == str(other).rpartition("@")[2].strip().lower())


def suggestion_text(email, suggestion):
    if same_domain(email, suggestion) or not str(email).isascii():
        return ("В адресе смешаны похожие русские и латинские буквы — "
                "латиницей он пишется %s" % suggestion)
    return "Похоже на опечатку: имелся в виду %s?" % suggestion.rpartition("@")[2]


def one_step_apart(a, b):
    """Одна лишняя, пропущенная, чужая буква или две соседние местами."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    start = 0
    while start < min(len(a), len(b)) and a[start] == b[start]:
        start += 1
    if len(a) == len(b):
        if a[start + 1:] == b[start + 1:]:
            return True
        return (a[start:start + 2] == b[start:start + 2][::-1]
                and a[start + 2:] == b[start + 2:])
    short, long = (a, b) if len(a) < len(b) else (b, a)
    return short[start:] == long[start + 1:]


def near_provider(domain, known=(), words=()):
    """Крупный почтовик в одном шаге от домена или пустая строка."""
    domain = str(domain or "").strip().lower().rstrip(".")
    label, _, zone = domain.partition(".")
    if not label or not zone or domain in known:
        return ""
    for giant in _GIANTS:
        name, _, home = giant.partition(".")
        if label == name:
            if home == "com" and one_step_apart(zone, home):
                return giant
            continue
        if zone != home or not one_step_apart(label, name):
            continue
        if label in words:
            # «cloud.com» — не промах мимо iCloud, а настоящая компания.
            continue
        if giant == "gmail.com" and label[1:] == name[1:]:
            # fmail, hmail, zmail… — имена десятков настоящих служб.
            continue
        return giant
    return ""
