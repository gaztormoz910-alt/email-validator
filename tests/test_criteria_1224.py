# -*- coding: utf-8 -*-
"""Десять находок аудита критериев 24.12.2026.

Каждая воспроизведена на поддельном сервере, который говорит по SMTP
по-настоящему, и рядом с каждой стоит контроль: новое правило не должно
срабатывать там, где прежнее поведение было верным.
"""
import os
import smtplib
import socket
import ssl
import threading
import time

import pytest

from core import smtp_session
from core.confirmation import BACKUP_ACCEPTS_ALL_REASON
from core.network import NetworkValidator
from core.smtp_codes import blames_sender, classify_smtp_response, demands_tls

TLS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tls")
ДОМЕН = "firma-proba.com"
ЖИВОЙ = "anna.petrova@" + ДОМЕН
НЕТ = "netakogo.zdes@" + ДОМЕН
ДА_250 = "250 2.1.5 Ok"
НЕТ_550 = "550 5.1.1 User unknown"


def честный(адрес):
    return ДА_250 if адрес.split("@")[0] in ("anna.petrova", "postmaster", "abuse") else НЕТ_550


def всеядный(_адрес):
    return ДА_250


class Сервер:
    """Маленький почтовый сервер на 127.0.0.1."""

    def __init__(self, rcpt=честный, mail=None, пауза=0.0, tls="нет", один_на_пустого=False,
                 helo=None):
        self.rcpt, self.mail, self.пауза = rcpt, mail, пауза
        self.tls, self.один_на_пустого, self.helo = tls, один_на_пустого, helo
        self.команды = []
        self.сеансов = 0
        self._s = socket.socket()
        self._s.bind(("127.0.0.1", 0))
        self._s.listen(20)
        self.порт = self._s.getsockname()[1]
        threading.Thread(target=self._принимать, daemon=True).start()

    def закрыть(self):
        self._s.close()

    def _принимать(self):
        while True:
            try:
                conn, _ = self._s.accept()
            except OSError:
                return
            self.сеансов += 1
            threading.Thread(target=self._сеанс, args=(conn,), daemon=True).start()

    def _сеанс(self, conn):
        зашифровано = False
        try:
            time.sleep(self.пауза)
            f = conn.makefile("rwb")

            def сказать(текст):
                f.write((текст + "\r\n").encode())
                f.flush()

            сказать("220 mx.%s ESMTP" % ДОМЕН)
            отправитель, получателей = None, 0
            while True:
                сырьё = f.readline()
                if not сырьё:
                    return
                строка = сырьё.decode("utf-8", "replace").strip()
                вверх = строка.upper()
                self.команды.append(("tls " if зашифровано else "") + строка)
                if вверх.startswith("EHLO") or вверх.startswith("HELO"):
                    if self.helo and self.helo(строка[5:]):
                        сказать(self.helo(строка[5:]))
                    elif self.tls != "нет" and not зашифровано and вверх[0] == "E":
                        сказать("250-mx")
                        сказать("250 STARTTLS")
                    else:
                        сказать("250 mx")
                elif вверх.startswith("STARTTLS"):
                    сказать("220 2.0.0 Ready")
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    context.load_cert_chain(os.path.join(TLS, "corp.pem"),
                                            os.path.join(TLS, "corp.key"))
                    conn = context.wrap_socket(conn, server_side=True)
                    f = conn.makefile("rwb")
                    зашифровано = True
                elif вверх.startswith("MAIL"):
                    if self.tls == "mail" and not зашифровано:
                        сказать("530 5.7.0 Must issue a STARTTLS command first")
                        continue
                    if self.tls == "421" and not зашифровано:
                        сказать("421 4.7.0 TLS is required, closing connection")
                        return
                    отправитель = строка[строка.find("<") + 1:строка.find(">")]
                    получателей = 0
                    сказать((self.mail(отправитель) if self.mail else "") or "250 2.1.0 Ok")
                elif вверх.startswith("RCPT"):
                    if self.tls == "rcpt" and not зашифровано:
                        сказать("550 5.7.10 Encryption needed")
                        continue
                    получателей += 1
                    if self.один_на_пустого and not отправитель and получателей > 1:
                        сказать("550 5.5.0 Bounces must have a single addressee")
                        continue
                    сказать(self.rcpt(строка[строка.find("<") + 1:строка.find(">")].lower()))
                elif вверх.startswith("VRFY"):
                    сказать("252 2.0.0 Cannot verify")
                elif вверх.startswith("QUIT"):
                    сказать("221 2.0.0 Bye")
                    return
                else:
                    сказать("250 2.0.0 Ok")
        except (OSError, ValueError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def писем_от(self):
        return [к[к.find("<") + 1:к.find(">")] for к in self.команды if "MAIL FROM" in к.upper()]


@pytest.fixture
def мир(monkeypatch):
    серверы = []

    def собрать(*mx, timeout=3, запасные=()):
        """mx — пары (имя, Сервер); запасные — имена с худшим приоритетом."""
        карта = dict(mx)
        серверы.extend(карта.values())
        v = NetworkValidator(timeout=timeout, proxies=None)

        class Клиент(smtplib.SMTP):
            def connect(self, host="localhost", port=0, source_address=None):
                return super().connect("127.0.0.1", карта[host].порт)

        v._make_smtp_connection = lambda proxy=None: v._track(Клиент(timeout=v.timeout))
        v._note_mx_order(ДОМЕН, [(20 if имя in запасные else 10, имя) for имя in карта])
        # Вежливая пауза перед каждым звонком здесь только растягивала бы набор.
        v._mx_delay = lambda mx: 0.0
        v.get_mx_records = lambda домен: list(карта)
        v.mx_hosts_alive = lambda hosts: None
        v.check_dns_health = lambda домен, mx_record="": {
            "has_spf": True, "has_dmarc": True, "has_dkim": False, "score": 0}
        v.карта = карта
        return v

    monkeypatch.setattr("core.network.filter_mx_hosts", lambda mx, resolve=None: (list(mx), []))
    yield собрать
    for сервер in серверы:
        сервер.закрыть()


# --- 1. запасной сервер ----------------------------------------------------

def test_1_refusal_of_main_server_survives_accept_all_backup(мир):
    v = мир(("mx1", Сервер()), ("mx2", Сервер(всеядный)), запасные=("mx2",))
    ответ = v.check_email(НЕТ)
    assert ответ["status"] == "invalid", ответ["reason"]
    assert v.catchall_cache.get(ДОМЕН) is False


def test_1_accept_all_second_server_does_not_cancel_a_refusal(мир):
    v = мир(("mx1", Сервер()), ("mx2", Сервер(всеядный)))
    assert v.check_email(НЕТ)["status"] == "invalid"


def test_1_control_honest_second_server_still_contradicts(мир):
    v = мир(("mx1", Сервер(lambda a: НЕТ_550)),
            ("mx2", Сервер(lambda a: ДА_250 if a == НЕТ else НЕТ_550)))
    assert v.stealth_smtp_ping(НЕТ, ["mx1", "mx2"])["status"] == "risky"


def test_1_silent_main_and_accept_all_backup_prove_nothing(мир):
    v = мир(("mx1", Сервер(mail=lambda a: "421 4.3.2 Service not available")),
            ("mx2", Сервер(всеядный)), запасные=("mx2",))
    ответ = v.check_email(ЖИВОЙ)
    assert ответ["status"] == "unknown" and BACKUP_ACCEPTS_ALL_REASON in ответ["reason"]
    assert not v.catchall_cache.get(ДОМЕН), "приговор домену вынес запасной сервер"
    assert v.memory.catchall_get(ДОМЕН) is None, "и он осел в памяти на 30 дней"
    v.карта["mx1"] = Сервер()
    assert v.check_email(ЖИВОЙ)["status"] == "valid", "ожил основной — ответ за ним"


def test_1_backup_is_not_excused_by_what_the_main_server_said(мир):
    """Адрес принял запасной, выдуманный отверг основной: это разные серверы."""
    v = мир(("mx1", Сервер()), ("mx2", Сервер(всеядный)), запасные=("mx2",))
    v._note_fake_rejected(ДОМЕН, None)
    ответ = v._confirm_acceptance(ДОМЕН, {"status": "valid", "reason": "250 Ok",
                                          "answered_by": "mx2"}, ["mx1", "mx2"])
    assert ответ["status"] == "unconfirmed"


def test_1_control_honest_backup_may_confirm(мир):
    v = мир(("mx1", Сервер(mail=lambda a: "421 4.3.2 Service not available")),
            ("mx2", Сервер()), запасные=("mx2",))
    assert v.check_email(ЖИВОЙ)["status"] == "valid"


def test_1_control_equal_accept_all_server_still_means_catchall(мир):
    v = мир(("mx1", Сервер(всеядный)), ("mx2", Сервер(всеядный)))
    assert v.check_email(ЖИВОЙ)["status"] == "catchall"


def test_1_backup_of_the_same_operator_is_not_a_stranger(мир):
    v = мир(("mx1", Сервер()))
    v._note_mx_order("corp-proba.com", [(1, "aspmx.l.google.com"), (5, "alt1.aspmx.l.google.com"),
                                        (10, "aspmx2.googlemail.com"), (50, "mx.backup-proba.net")])
    assert not v.is_backup_mx("corp-proba.com", "aspmx2.googlemail.com")
    assert v.is_backup_mx("corp-proba.com", "MX.backup-proba.net.")


def test_1_old_memory_is_not_trusted_for_domains_with_a_backup(tmp_path):
    from core.longterm import LongTermMemory
    память = LongTermMemory(str(tmp_path / "m.sqlite"))
    память.catchall_put("a-proba.com", True)
    assert память.catchall_get("a-proba.com", by_main_server=True) is True
    память._conn.execute("UPDATE catchall SET is_catchall = 1") if hasattr(память, "_conn") \
        else pytest.skip("другое устройство памяти")
    assert память.catchall_get("a-proba.com") is True
    assert память.catchall_get("a-proba.com", by_main_server=True) is None


# --- 2. ответы серверов ----------------------------------------------------

@pytest.mark.parametrize("код, текст, ждём", [
    (552, "5.1.1 Boite du destinataire pleine. Recipient overquota. OFR_417", "full"),
    (552, "5.1.1 Boîte du destinataire pleine".encode("latin-1"), "full"),
    (550, "5.1.1 <a@firma-proba.com>: mailbox is full", "full"),
    (554, "This IP has been blocked for the day, for attempting to mail too many "
          "invalid recipients. IB113", "unknown"),
    (550, "This IP has sent too many messages this hour. IB504", "unknown"),
    (554, "Transaction failed, connection closed", "unknown"),
    (550, "Error: no valid recipients from 192.0.2.7", "не invalid"),
    (550, "MX records point to non-existent hosts", "не invalid"),
    (550, "Utilisateur inconnu", "invalid"),
    (550, "Empfänger unbekannt".encode("latin-1"), "invalid"),
    (550, "No existe ese usuario", "invalid"),
    (550, "Nessun utente simile in questo indirizzo", "invalid"),
    (550, "Пользователь не найден", "invalid"),
    (550, "not a valid recipient", "invalid"),
    (550, "backscatter protection detected an invalid or expired email address", "unknown"),
])
def test_2_reply_is_read_for_what_it_says(код, текст, ждём):
    статус = classify_smtp_response(код, текст)["status"]
    assert статус != "invalid" if ждём == "не invalid" else статус == ждём


@pytest.mark.parametrize("код, текст, ждём", [
    (550, "5.1.1 User unknown (over quota check)", "invalid"),
    (550, "account closed", "disabled"),
    (550, "Expéditeur inconnu", "invalid-no"),
    (550, "Sender is not a valid user", "invalid-no"),
    (550, "5.1.8 Sender address could not be found", "invalid-no"),
    (550, "User not known to be allowed to relay", "invalid-no"),
    (550, "5.1.1 too many invalid recipients; user unknown", "invalid"),
])
def test_2_control_neighbouring_replies_keep_their_meaning(код, текст, ждём):
    статус = classify_smtp_response(код, текст)["status"]
    assert статус != "invalid" if ждём == "invalid-no" else статус == ждём


def test_2_old_misread_verdicts_do_not_outlive_the_fix(tmp_path):
    """Приговор живёт в кэше 90 дней: без переспроса ошибка пережила бы правку."""
    from core.cache import ResultCache
    кэш = ResultCache(path=str(tmp_path / "c.sqlite"))
    записи = {"orange": "5.1.1 552 Получателя не существует",
              "godaddy": "554 Получателя не существует [второго мнения не было]",
              "yahoo": "554 Получателя не существует",
              "честный": "5.1.1 550 Получателя не существует"}
    for имя, причина in записи.items():
        кэш.put(имя + "@proba.example", "Invalid/Bounce", причина,
                "mta5.am0.yahoodns.net" if имя == "yahoo" else "mx.proba.example", {})
    новая = кэш.get("orange@proba.example")
    assert новая is not None, "новые записи — уже по новым правилам"
    assert новая["data"] == {}, "служебная отметка утекла в строку таблицы"
    кэш.record_bounce("otskok@proba.example", "554 Получателя не существует")
    # Так записывала прежняя версия: без отметки о чтении.
    кэш._conn.execute("UPDATE results SET payload = '{}'")
    есть = {имя: кэш.get(имя + "@proba.example") is not None for имя in [*записи, "otskok"]}
    assert есть == {"orange": False, "godaddy": False, "yahoo": True, "честный": True,
                    "otskok": True}


# --- 3. провайдер по серверу -----------------------------------------------

@pytest.mark.parametrize("домен, mx, нужно", [
    ("telekom-proba.net", "ff-ip4-mx-vip1.prodigy-proba.mail.am0.yahoodns.net", (True, False)),
    ("hotmail-proba.be", "eur.olc.protection.outlook.com", (False, True)),
    ("corp-proba.com", "corp-proba-com.mail.protection.outlook.com", (False, False)),
    ("corp-proba.com", "aspmx.l.google.com", (False, False)),
    ("yahoo.co.jp", "mx1.mail.yahoo.co.jp", (False, False)),
    ("yahoo.com", "mx.neponyatno-proba.test", (True, False)),
    ("corp-proba.com", "mx.notyahoodns.net", (False, False)),
])
def test_3_requirements_follow_the_server_not_the_name(мир, домен, mx, нужно):
    assert мир(("mx1", Сервер())).route_needs(домен, [mx]) == нужно


def test_3_giant_known_by_server_is_never_catchall(мир):
    v = мир(("mx1", Сервер()))
    v.mx_cache["telekom-proba.net"] = ["mx-vip1.mail.am0.yahoodns.net"]
    v.mx_cache["firma-u-yahoo.com"] = ["mx-biz.mail.am0.yahoodns.net"]
    v.mx_cache["firma-u-google.com"] = ["aspmx.l.google.com"]
    assert v._is_never_catchall("telekom-proba.net")
    assert not v._is_never_catchall("firma-u-yahoo.com")
    assert not v._is_never_catchall("firma-u-google.com")


def test_3_giant_known_by_server_keeps_the_control_question(мир):
    v = мир(("mx1", Сервер(всеядный)))
    v._runs_on_giant = lambda домен: True
    # Домен уже проверяли: плановый вопрос о выдуманном сейчас не положен, и
    # остаётся только тот, что задаётся в каждом сеансе.
    v._domain_checks[ДОМЕН] = 1
    ответ = v.check_email(ЖИВОЙ)
    assert ответ["status"] == "catchall", ответ["reason"]


# --- 4. Microsoft 365 за любым сервером, принимающим всех --------------------

M365 = "firma-proba-com.mail.protection.outlook.com"


def _с_m365(мир, каталог, mx="mx1"):
    v = мир((mx, Сервер(всеядный)), (M365, каталог))
    v.get_mx_records = lambda домен: [mx]
    v.mx_hosts_alive = lambda hosts: True if list(hosts) == [M365] else None
    return v


def test_4_unknown_gateway_is_asked_too(мир):
    v = _с_m365(мир, Сервер())
    ответ = v.check_email(ЖИВОЙ)
    assert ответ["status"] == "valid" and "Microsoft 365" in ответ["reason"]
    # второй раз — уже из памяти «домен принимает всех», спросить надо и тогда
    assert v.check_email(ЖИВОЙ)["status"] == "valid"


def test_4_control_directory_refusal_is_not_a_verdict(мир):
    assert _с_m365(мир, Сервер()).check_email(НЕТ)["status"] == "catchall"


def test_4_control_blind_directory_is_asked_once(мир):
    каталог = Сервер(всеядный)
    v = _с_m365(мир, каталог)
    for _ in range(3):
        assert v.check_email(ЖИВОЙ)["status"] == "catchall"
    assert каталог.сеансов == 1


# --- 5. имя и отправитель --------------------------------------------------

def test_5_exit_introduces_itself_by_its_dns_name(мир):
    v = мир(("mx1", Сервер()))
    v._proxy_profiles = {
        "a:1": {"exit_ip": "192.0.2.7", "exit_addr": "192.0.2.7", "has_ptr": True,
                "rdns": "Host-7.Proba-Net.example."},
        "b:1": {"exit_ip": "192.0.2.8", "exit_addr": "192.0.2.8", "has_ptr": False,
                "rdns": "chuzhoe.proba-net.example"},
        "c:1": {"exit_ip": "192.0.2.9", "exit_addr": "192.0.2.9", "has_ptr": True,
                "rdns": "x\r\nMAIL FROM:<a@b.example>"},
        "d:1": {"exit_ip": "2001:db8:1:2::/64", "exit_addr": "2001:db8:1:2::7",
                "has_ptr": None, "rdns": None},
    }
    assert v._helo_for("a:1") == "host-7.proba-net.example"
    assert v._helo_for("b:1") == "[192.0.2.8]"
    assert v._helo_for("c:1") == "[192.0.2.9]", "перевод строки ушёл бы командой серверу"
    assert v._helo_for("d:1") == "[IPv6:2001:db8:1:2::7]"


def _только(годится):
    return lambda от: "" if годится(от) else (
        "550 5.7.1 <%s>: Sender address rejected: Access denied" % от)


def test_5_another_sender_is_tried_and_remembered(мир):
    первый = []
    сервер = Сервер(mail=lambda от: первый.append(от) or _только(
        lambda x: x != первый[0])(от))
    v = мир(("mx1", сервер))
    assert v.check_email(ЖИВОЙ)["status"] == "valid"
    до = len(сервер.писем_от())
    v._do_single_ping(ЖИВОЙ, "mx1")
    assert сервер.писем_от()[до:] == [v._habit("mx1", "sender")], "подошедший не запомнен"


def test_5_empty_sender_gets_its_control_in_a_new_transaction(мир):
    """Пустому отправителю положен один получатель. Прочти мы отказ второму
    как «выдуманный отвергнут» — принимающий всех домен стал бы «Годен»."""
    v = мир(("mx1", Сервер(всеядный, mail=_только(lambda от: от == ""), один_на_пустого=True)))
    # Один сеанс отдельно: в полной проверке выдуманный спрашивается ещё и до
    # живого, и эта подстраховка скрыла бы поломку вопроса внутри сеанса.
    сеанс = v._do_single_ping(ЖИВОЙ, "mx1", control_probe=True)
    assert сеанс.get("control_rcpt") != "rejected" and сеанс["status"] == "catchall", сеанс
    assert v.check_email(ЖИВОЙ)["status"] == "catchall"


def test_5_control_empty_sender_proves_a_real_mailbox(мир):
    v = мир(("mx1", Сервер(mail=_только(lambda от: от == ""), один_на_пустого=True)))
    assert v.check_email(ЖИВОЙ)["status"] == "valid"
    assert v.check_email(НЕТ)["status"] == "invalid"


def test_5_control_ip_refusal_does_not_shuffle_senders(мир):
    сервер = Сервер(mail=lambda от: "550 5.7.25 No reverse DNS for your IP")
    v = мир(("mx1", сервер))
    v._do_single_ping(ЖИВОЙ, "mx1")
    assert len(сервер.писем_от()) == 1


@pytest.mark.parametrize("текст, да", [
    ("5.1.8 Sender address rejected: Domain not found", True),
    ("5.7.1 Client host rejected: cannot find your reverse hostname", False),
    ("5.1.1 User unknown", False),
])
def test_5_sender_is_blamed_only_when_named(текст, да):
    assert blames_sender(550, текст) is да


# --- 6. шифрование по требованию -------------------------------------------

@pytest.mark.parametrize("где", ["mail", "rcpt", "421"])
def test_6_encryption_is_switched_on_when_demanded(мир, где):
    v = мир(("mx1", Сервер(tls=где)))
    assert v.check_email(ЖИВОЙ)["status"] == "valid"
    assert v.check_email(НЕТ)["status"] == "invalid"


def test_6_control_offered_encryption_is_left_alone(мир):
    сервер = Сервер(tls="можно")
    assert мир(("mx1", сервер)).check_email(ЖИВОЙ)["status"] == "valid"
    assert not [к for к in сервер.команды if "STARTTLS" in к.upper()]


@pytest.mark.parametrize("код, текст, да", [
    (530, "5.7.0 Must issue a STARTTLS command first", True),
    (550, "5.7.10 Encryption needed", True),
    (454, "4.7.0 TLS not available due to local problem", False),
    (250, "STARTTLS", False),
])
def test_6_demand_is_told_from_a_mention(код, текст, да):
    assert demands_tls(код, текст) is да


# --- 7. медленный сервер ---------------------------------------------------

def test_7_silent_server_gets_one_patient_call(мир, monkeypatch):
    monkeypatch.setattr(smtp_session, "PATIENT_TIMEOUT", 6)
    v = мир(("mx1", Сервер(пауза=1.6)), timeout=1)
    assert v.check_email(ЖИВОЙ)["status"] == "valid"


def test_7_control_mute_server_costs_patience_once(мир, monkeypatch):
    monkeypatch.setattr(smtp_session, "PATIENT_TIMEOUT", 2)
    сервер = Сервер(пауза=30)
    v = мир(("mx1", сервер), timeout=1)
    ждали, обычная = [], v._watch_line

    def линия(связь, mx):
        набрать = обычная(связь, mx)._get_socket

        def набор(*a):
            сокет = набрать(*a)
            ждали.append(сокет.gettimeout())
            return сокет
        связь._get_socket = набор
        return связь
    v._watch_line = линия
    ответ = v.stealth_smtp_ping(ЖИВОЙ, ["mx1"])
    assert ответ["status"] == "unknown" and "timeout" in ответ["reason"].lower()
    assert сервер.сеансов == 2
    v.stealth_smtp_ping(ЖИВОЙ, ["mx1"])
    assert сервер.сеансов == 3 and ждали == [1, 2, 1], "немой сервер снова ждали долго"


def test_7_through_a_proxy_patience_needs_two_silent_exits(мир):
    v = мир(("mx1", Сервер()))
    v._proxy_profiles = {"a:1": {"exit_ip": "192.0.2.1"}, "b:1": {"exit_ip": "192.0.2.2"}}
    звонки = []
    v._do_single_ping = lambda *a, **k: звонки.append(k["proxy"]) or {"status": "valid",
                                                                      "smtp_banner": ""}
    тишина, молчали = {"status": "unknown", "redial": "silence"}, set()
    assert v._ping_again_if_worth(ЖИВОЙ, "mx1", "a:1", тишина, молчали) is тишина
    assert v._ping_again_if_worth(ЖИВОЙ, "mx1", "a:1", тишина, молчали) is тишина
    assert v._ping_again_if_worth(ЖИВОЙ, "mx1", "b:1", тишина, молчали)["status"] == "valid"
    assert звонки == ["b:1"]


# --- 8. похожие буквы ------------------------------------------------------

@pytest.mark.parametrize("адрес, ждём", [
    ("anna.demo@gm\u0430il.com", "anna.demo@gmail.com"),
    ("\u0430nna.demo@gmail.com", "anna.demo@gmail.com"),
    ("anna.demo@xn--gmil-63d.com", "anna.demo@gmail.com"),
    ("иван@почта.рф", None),
    ("anna.demo@bücher-proba.de", None),
    ("anna.demo@gmail.com", None),
    ("вася.demo@corp-proba.com", None),
])
def test_8_mixed_alphabets_are_suggested(адрес, ждём):
    from core.cleaner import EmailCleaner
    assert EmailCleaner().suggest_domain_fix(адрес) == ждём


def test_8_foreign_letter_in_the_name_does_not_blame_the_domain():
    from core.cleaner import EmailCleaner
    from core.settle import SettleMixin

    s = SettleMixin()
    s.cleaner = EmailCleaner()
    data = {}
    s._mark_typo_domain("\u0430nna.demo@gmail.com", data, "gmail-smtp-in.l.google.com")
    assert "typo_of" not in data


# --- 9. опечатки и парковки ------------------------------------------------

@pytest.mark.parametrize("домен, mx, ждём", [
    ("gmaol.com", None, "gmail.com"), ("hotnail.com", None, "hotmail.com"),
    ("ynadex.ru", None, "yandex.ru"), ("gmail.cm", None, "gmail.com"),
    ("cloud.com", None, None), ("fmail.com", None, None), ("email.com", None, None),
    ("ymail.com", None, None), ("yandex.kz", None, None), ("mai.ru", None, None),
    ("ao.com", None, None), ("gmc.com", None, None),
    ("oytlook.com", ["aspmx.l.google.com"], None),
    ("oytlook.com", ["mx.oytlook.com"], "outlook.com"),
])
def test_9_one_key_away_from_a_big_provider(домен, mx, ждём):
    from core.cleaner import EmailCleaner
    вышло = EmailCleaner().suggest_domain_fix("anna.demo@" + домен, mx)
    assert вышло == (ждём and "anna.demo@" + ждём)


def test_9_confirmed_mailbox_is_not_called_a_typo_by_guess():
    from core.cleaner import EmailCleaner
    from core.settle import SettleMixin

    s = SettleMixin()
    s.cleaner = EmailCleaner()
    for статус, ждём in (("valid", None), ("unknown", "hotmail.com")):
        data = {"suggested_email": "уже есть"}
        s._typo_hint_on_live_mx("anna.demo@hotnail.com", data,
                                {"status": статус, "mx_record": "mail.hotnail.com"}, True)
        assert data.get("typo_of") == ждём


@pytest.mark.parametrize("mx, да", [
    ("void.blackhole.mx", True), ("mail.h-email.net", True),
    ("mx.notblackhole.mx", False), ("mail.oh-email.net", False),
])
def test_9_typo_domain_stubs_are_parking(mx, да):
    from core.heuristics import is_parked_domain
    assert is_parked_domain([mx]) is да


# --- 10. нулевой MX --------------------------------------------------------

class _Запись:
    def __init__(self, preference, exchange):
        self.preference, self.exchange = preference, exchange


@pytest.mark.parametrize("записи, ждём", [
    ([(0, ".")], []), ([(10, ".")], []), ([(0, "."), (10, ".")], []),
    ([(10, "."), (20, "mx.proba.example.")], ["mx.proba.example"]),
    ([(20, "b.proba.example."), (10, "a.proba.example.")],
     ["a.proba.example", "b.proba.example"]),
])
def test_10_null_mx_means_no_mail_with_any_preference(записи, ждём):
    v = NetworkValidator(timeout=2, proxies=None)
    v.resolver = type("R", (), {
        "nameservers": [],
        "resolve": lambda self, имя, тип="A", **k: [_Запись(*з) for з in записи]})()
    assert v.get_mx_records("nullmx-proba.com") == ждём
