# -*- coding: utf-8 -*-
"""Чей почтовый сервер отвечает за домен и какой из серверов главный.

Правила Yahoo и Microsoft включались по ИМЕНИ домена, а имён у них сотни:
hotmail.be, att.net и yahoo.com.tw шли как чужие, без чистого выхода и PTR.
Сервер же у них один и тот же, поэтому провайдер узнаётся по нему.
"""
from core.mail_constants import (AOL_DOMAINS, MICROSOFT_DOMAINS,
                                 NEEDS_CLEAN_IP_DOMAINS, SECURITY_GATEWAY_MX,
                                 YAHOO_DOMAINS)

__all__ = ["MailRouteMixin", "family_of_host", "family_of", "operator_of",
           "corporate_mail", "split_mx"]

# Порядок важен: «olc.protection.outlook.com» (личная почта Microsoft) — другой
# сервер и другие правила, чем «mail.protection.outlook.com» (Microsoft 365).
_FAMILY_SUFFIXES = (
    ("olc.protection.outlook.com", "microsoft"),
    ("mail.protection.outlook.com", "m365"),
    ("mx.microsoft", "m365"),
    ("yahoodns.net", "yahoo"),
    ("mail.yahoo.com", "yahoo"),
    # Японский Yahoo — отдельная компания со своими серверами: требование
    # обратного DNS, снятое с американского, на неё не распространяется.
    ("mail.yahoo.co.jp", "yahoo_jp"),
    ("mail.icloud.com", "icloud"),
    ("google.com", "google"),
    ("googlemail.com", "google"),
    ("yandex.net", "yandex"),
    ("yandex.ru", "yandex"),
    ("mail.ru", "mailru"),
    ("protonmail.ch", "proton"),
    ("zoho.com", "zoho"),
    ("zoho.eu", "zoho"),
    ("zoho.in", "zoho"),
    ("messagingengine.com", "fastmail"),
)


def _host(value):
    return value.strip().lower().rstrip(".") if isinstance(value, str) else ""


def _under(host, suffix):
    return host == suffix or host.endswith("." + suffix)


def family_of_host(host):
    low = _host(host)
    for suffix, family in _FAMILY_SUFFIXES:
        if low and _under(low, suffix):
            return family
    return ""


def family_of(mx_records):
    if isinstance(mx_records, str):
        return family_of_host(mx_records)
    if not isinstance(mx_records, (list, tuple)) or not mx_records:
        return ""
    return family_of_host(mx_records[0])


def operator_of(host):
    """Кто держит сервер: два MX одного крупного оператора знают один и тот же
    список ящиков, какой бы приоритет у них ни стоял."""
    low = _host(host)
    if not low:
        return ""
    for suffix, vendor in SECURITY_GATEWAY_MX.items():
        if _under(low, suffix):
            return vendor
    return family_of_host(low)


def corporate_mail(mx_records):
    """Почта на Google Workspace, Microsoft 365 или за платным шлюзом: домен
    ведёт настоящая организация, а не ловец чужих опечаток."""
    hosts = [mx_records] if isinstance(mx_records, str) else (mx_records or [])
    for host in hosts:
        family = family_of_host(host)
        if family in ("google", "m365"):
            return True
        if operator_of(host) and not family:
            return True
    return False


def split_mx(answers):
    """MX-записи → [(приоритет, имя)] без «нулевых».

    «Точка» вместо имени значит «почты нет» (RFC 7505). Стандарт просит
    приоритет 0, но пишут и «10 .»: раньше такое имя становилось пустой
    строкой, и движок подключался к собственному компьютеру.
    """
    pairs = []
    for record in answers:
        name = str(record.exchange).strip().rstrip(".")
        if name:
            pairs.append((record.preference, name))
    pairs.sort(key=lambda pair: pair[0])
    return pairs


class MailRouteMixin:

    def _mx_ranks(self):
        store = self.__dict__.get("_mx_rank_store")
        if store is None:
            from core.bounded import BoundedCache
            store = self.__dict__.setdefault("_mx_rank_store", BoundedCache())
        return store

    def _note_mx_order(self, domain, pairs):
        """Запомнить, какие серверы домена — запасные."""
        if not pairs:
            return
        best = min(preference for preference, _name in pairs)
        main = [name for preference, name in pairs if preference == best]
        operators = {operator_of(name) for name in main} - {""}
        spare = frozenset(_host(name) for preference, name in pairs
                          if preference > best and operator_of(name) not in operators)
        self._mx_ranks()[str(domain).lower()] = spare

    def is_backup_mx(self, domain, host):
        """Запасной сервер часто принимает всё подряд и лишь пересылает почту
        основному: о ящиках домена он не знает и решать за него не может."""
        spare = self._mx_ranks().get(str(domain or "").lower())
        return bool(spare) and _host(host) in spare

    def has_backup_mx(self, domain):
        return bool(self._mx_ranks().get(str(domain or "").lower()))

    def mail_family(self, domain, mx_records=None):
        low = str(domain or "").strip().lower()
        hosts = mx_records
        if not hosts:
            with self.mx_lock:
                hosts = self.mx_cache.get(low)
        family = family_of(hosts)
        if family:
            return family
        if low in YAHOO_DOMAINS or low in AOL_DOMAINS:
            return "yahoo"
        if low in MICROSOFT_DOMAINS:
            return "microsoft"
        return ""

    def _runs_on_giant(self, domain):
        with self.mx_lock:
            hosts = self.mx_cache.get(str(domain or "").lower())
        # «mx-biz» у Yahoo — почта чужих фирм, там приём всех адресов возможен.
        return bool(hosts) and family_of(hosts) in ("yahoo", "microsoft") \
            and not _host(hosts[0]).startswith("mx-biz")

    def route_needs(self, domain, mx_records=None):
        """(нужен обратный DNS, нужен чистый выход)."""
        low = str(domain or "").strip().lower()
        family = self.mail_family(low, mx_records)
        return (family == "yahoo",
                low in NEEDS_CLEAN_IP_DOMAINS or family in ("microsoft", "icloud"))
