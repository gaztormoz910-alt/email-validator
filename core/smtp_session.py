# -*- coding: utf-8 -*-
"""Как мы ведём разговор с почтовым сервером: чем представляемся, от кого
спрашиваем, когда включаем шифрование и сколько ждём.

Всё здесь — ответ на ОТКАЗ разговаривать с нами. Обычный диалог не меняется и
не дорожает: лишние шаги делаются только после того, как сервер сам сказал,
что ему не так, или замолчал.
"""
import ipaddress
import re
import smtplib
import ssl
import threading

from core.bounded import BoundedCache
from core.mail_constants import MAIL_FROM_POOL
from core.mail_route import family_of_host
from core.proxy_transport import exit_ip_from_banner
from core.smtp_codes import blames_our_ip, blames_sender, demands_tls

__all__ = ["SmtpSessionMixin", "PATIENT_TIMEOUT", "is_silence", "helo_literal",
           "sane_hostname"]

# RFC 5321 отводит серверу на приветствие пять минут; открытый валидатор
# Reacher ждёт фильтры SpamExperts 45 секунд. Столько же ждём и мы, но один
# раз на сервер и только если быстрая попытка кончилась молчанием.
PATIENT_TIMEOUT = 45

# Сколько раз подряд терпение может не окупиться, прежде чем прогон перестанет
# его тратить: пул молчащих прокси иначе добавил бы 45 секунд каждому домену.
PATIENCE_BUDGET = 20

_HOSTNAME_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$")


def sane_hostname(name):
    """Имя из чужого PTR попадает в нашу команду серверу, поэтому берётся
    только то, что целиком похоже на имя хоста."""
    if not isinstance(name, str):
        return ""
    low = name.strip().lower().rstrip(".")
    return low if _HOSTNAME_RE.match(low) else ""


def helo_literal(ip):
    try:
        address = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return ""
    return "[%s%s]" % ("IPv6:" if address.version == 6 else "", address.compressed)


def is_silence(error):
    """Кончилось ли всё таймаутом. smtplib прячет его внутрь «сервер
    отключился», и молчание не отличалось от разрыва."""
    seen = set()
    while isinstance(error, BaseException) and id(error) not in seen:
        if isinstance(error, TimeoutError):
            return True
        seen.add(id(error))
        error = error.__cause__ or error.__context__
    return False


def _tls_context():
    # Проверяется ящик, а не сертификат: у половины почтовых серверов он
    # самоподписанный, и сами почтовики его друг у друга не сверяют.
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


class SmtpSessionMixin:

    def _mx_habits(self):
        store = self.__dict__.get("_mx_habit_store")
        if store is None:
            store = self.__dict__.setdefault("_mx_habit_store", BoundedCache())
        return store

    def _habit(self, mx, name):
        return (self._mx_habits().get(str(mx or "").lower()) or {}).get(name)

    def _learn(self, mx, **habits):
        key = str(mx or "").lower()
        self._mx_habits()[key] = dict(self._mx_habits().get(key) or {}, **habits)

    # --- чем представляемся ---------------------------------------------

    def _exit_name(self, proxy):
        """Имя, под которым этот выход известен в DNS. Выдуманное имя Postfix
        отвергает настройкой reject_unknown_helo_hostname."""
        profile = self._proxy_profiles.get(proxy) or {}
        if profile.get("has_ptr") is not False:
            name = sane_hostname(profile.get("rdns"))
            if name:
                return name
        # Только точный адрес: «exit_ip» у IPv6 — это номер подсети, а не выход.
        return helo_literal(profile.get("exit_addr"))

    def _learn_direct_exit(self, mx, ehlo_msg):
        """Без прокси свой внешний адрес неоткуда взять, зато Google и
        Microsoft называют его в ответе на EHLO."""
        if self.__dict__.get("_direct_exit_known") or not family_of_host(mx):
            return
        text = (ehlo_msg.decode("utf-8", "ignore") if isinstance(ehlo_msg, bytes)
                else str(ehlo_msg or ""))
        ip = exit_ip_from_banner(text)
        try:
            if not ip or not ipaddress.ip_address(ip).is_global:
                return
        except ValueError:
            return
        self.__dict__["_direct_exit_known"] = True
        name = sane_hostname(self.get_ptr_hostname(ip)) if self.check_fcrdns(ip) else ""
        self.helo_name = name or helo_literal(ip) or self.helo_name

    # --- сколько ждём ----------------------------------------------------

    def _watch_line(self, server, mx):
        """Отличить «сервер недоступен» от «соединился и молчит»: ждать дольше
        есть смысл только во втором случае."""
        dial = getattr(server, "_get_socket", None)
        patience = self._habit(mx, "patience")
        if not callable(dial):
            return server

        def dialled(host, port, timeout):
            sock = dial(host, port, timeout)
            server.line_is_up = True
            if patience:
                sock.settimeout(max(patience, self.timeout))
            return sock

        server._get_socket = dialled
        return server

    def _patience_ledger(self):
        return self.__dict__.setdefault(
            "_patience_state", {"lock": threading.Lock(), "wasted": 0})

    def _be_patient(self, mx):
        ledger = self._patience_ledger()
        with ledger["lock"]:
            if (self._habit(mx, "patience") is not None
                    or self.timeout >= PATIENT_TIMEOUT
                    or ledger["wasted"] >= PATIENCE_BUDGET):
                return False
            self._learn(mx, patience=PATIENT_TIMEOUT)
            return True

    def _patience_paid_off(self, mx, result):
        ledger = self._patience_ledger()
        silent = result.get("redial") == "silence"
        with ledger["lock"]:
            if silent:
                ledger["wasted"] += 1
            elif "smtp_banner" in result:
                ledger["wasted"] = 0
        if silent:
            self._learn(mx, patience=0)

    def _ping_again_if_worth(self, email, mx, proxy, result, silent_exits,
                             control_probe=False):
        """Второй звонок тому же серверу, когда ясно, что поменять: включить
        шифрование с порога или подождать дольше."""
        why = result.get("redial")
        if not why or self.aborted():
            return result
        if why == "silence":
            silent_exits.add(self._exit_key_of(proxy))
            # Молчит обычно не сервер, а сам прокси. Поэтому с прокси терпение
            # включается, только когда замолчали два разных выхода.
            if len(silent_exits) < (2 if proxy else 1) or not self._be_patient(mx):
                return result
        again = self._do_single_ping(email, mx, proxy=proxy, control_probe=control_probe)
        if why == "silence":
            self._patience_paid_off(mx, again)
        return again

    # --- шифрование ------------------------------------------------------

    def _start_tls(self, server, mx, helo):
        if getattr(server, "speaks_tls", False):
            return False
        try:
            if not server.has_extn("starttls"):
                return False
        except Exception:
            return False
        server._host = mx
        server.starttls(context=_tls_context())
        server.speaks_tls = True
        server.ehlo(helo)
        return True

    # --- от кого спрашиваем ----------------------------------------------

    @staticmethod
    def _one_recipient_each(server, asked=False):
        """Письму от пустого отправителя положен один получатель (RFC 5321).
        Второй вопрос в той же транзакции отвергли бы за это, а мы прочли бы
        отказ как «выдуманный адрес отвергнут» и выдали ложное «Годен»."""
        ask = server.rcpt
        state = {"asked": bool(asked)}

        def rcpt(address, *args, **kwargs):
            if state["asked"]:
                server.rset()
                code, message = server.mail("")
                if code >= 400:
                    raise smtplib.SMTPSenderRefused(code, message, "")
            state["asked"] = True
            return ask(address, *args, **kwargs)

        server.rcpt = rcpt

    def _sender_for(self, mx, usual):
        known = self._habit(mx, "sender")
        return usual if known is None else known

    @staticmethod
    def _say_mail(server, sender, options):
        if options:
            answer = server.mail(sender, options=options)
            # RSET в smtplib возвращает кодировку команд к ASCII, и адрес с
            # буквами вне латиницы ушёл бы исключением вместо вопроса.
            server.command_encoding = "utf-8"
            return answer
        return server.mail(sender)

    @staticmethod
    def _other_senders(sender):
        zone = str(sender).rpartition("@")[2]
        others = [s for s in MAIL_FROM_POOL if s.rpartition("@")[2] != zone]
        # Пустой отправитель — последним: он обязателен к приёму по RFC 5321,
        # но часть серверов режет его как признак проверки адресов.
        return others[:1] + ([""] if sender else [])

    def _insist_on_mail(self, server, mx, helo, sender, options, code, message):
        """MAIL FROM отвергнут — исправить то, на что сервер пожаловался."""
        try:
            if code != 421 and demands_tls(code, message) and self._start_tls(server, mx, helo):
                self._learn(mx, tls=True)
                code, message = self._say_mail(server, sender, options)
            if code < 400 or code == 421 or blames_our_ip(code, message) \
                    or demands_tls(code, message):
                return code, message, sender
            for other in self._other_senders(sender):
                new_code, new_message = self._say_mail(server, other, options)
                if new_code < 400:
                    self._learn(mx, sender=other)
                    return new_code, new_message, other
        except (smtplib.SMTPException, OSError):
            pass
        return code, message, sender

    def _insist_on_rcpt(self, server, mx, helo, email, sender, options, code, message):
        """Отказ на RCPT TO, но не про ящик: сервер требует шифрования или
        недоволен отправителем. Поправить и спросить о ящике ещё раз."""
        if code < 400 or code == 421:
            return code, message, sender
        try:
            if demands_tls(code, message) and self._start_tls(server, mx, helo):
                self._learn(mx, tls=True)
                if self._say_mail(server, sender, options)[0] >= 400:
                    return code, message, sender
                code, message = server.rcpt(email)
            if blames_sender(code, message):
                for other in self._other_senders(sender):
                    server.rset()
                    if self._say_mail(server, other, options)[0] >= 400:
                        continue
                    new_code, new_message = server.rcpt(email)
                    if not blames_sender(new_code, new_message):
                        self._learn(mx, sender=other)
                        if other == "":
                            self._one_recipient_each(server, asked=True)
                        return new_code, new_message, other
        except (smtplib.SMTPException, OSError, AttributeError):
            pass
        return code, message, sender

    def _call_failed(self, reason, server, error):
        """Разговор оборвался. Молчание после соединения отмечаем отдельно:
        только его лечит более долгое ожидание."""
        result = {"status": "unknown", "reason": reason}
        if getattr(server, "line_is_up", False) and is_silence(error):
            result["redial"] = "silence"
            result["reason"] = "Timeout: сервер соединился, но молчит"
        return result

    def _note_tls_hangup(self, mx, code, message, result):
        """421 закрывает соединение, поэтому шифрование включится со второго
        звонка — и сразу, до первой команды."""
        if code == 421 and demands_tls(code, message) and not self._habit(mx, "tls"):
            self._learn(mx, tls=True)
            result["redial"] = "tls"
        return result
