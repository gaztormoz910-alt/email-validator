# -*- coding: utf-8 -*-
from core.bounded import BoundedCache
from core.mail_route import family_of

__all__ = ["BehindGatewayMixin", "m365_hosts_for", "M365_SUFFIX"]

M365_SUFFIX = "mail.protection.outlook.com"


def m365_hosts_for(domain):
    d = str(domain or "").strip().lower().rstrip(".")
    if not d or "." not in d or not d.isascii() or d.startswith("[") or ".." in d:
        return []
    hosts = [d.replace(".", "-") + "." + M365_SUFFIX]
    if "-" in d:
        hosts.append(d.replace("-", "").replace(".", "-") + "." + M365_SUFFIX)
    return hosts


class BehindGatewayMixin:

    def behind_gateway_valid(self):
        with self.catchall_lock:
            return set(self.__dict__.get("_behind_gateway_valid", ()))

    def behind_gateway_domains(self):
        with self.catchall_lock:
            return set(self.__dict__.get("_behind_gateway_domains", ()))

    def _ask_behind_gateway(self, domain, email, result, gateway, original=None):
        """Адрес принят сервером, который принимает всех, — но за ним может
        стоять Microsoft 365 со списком ящиков. Спрашивается любой такой домен:
        шлюз, которого нет в нашем списке, ничем не хуже известного."""
        if result.get("status") != "catchall" or self.aborted():
            return result
        if family_of(result.get("mx_records")) in ("m365", "microsoft"):
            return result
        слепые = self.__dict__.setdefault("_m365_knows_nothing", BoundedCache())
        if str(domain).lower() in слепые:
            return result
        host = next((h for h in m365_hosts_for(domain)
                     if self.mx_hosts_alive([h]) is True), None)
        if host is None:
            return result
        proxy = None
        if self.has_proxies_configured():
            proxy, _все_пойманы = self._pick_for_domain(domain, False, True, "", None)
            if proxy is None:
                return result
        fake = self._control_address(domain)
        try:
            ответы = self._probe_recipients([email, fake], host, proxy=proxy) or []
        except Exception:
            return result
        if len(ответы) < 2:
            return result
        настоящий, выдуманный = ответы[0] or {}, ответы[1] or {}
        if выдуманный.get("status") == "valid":
            # Каталог у этой организации закрыт или пуст: спрашивать о каждом
            # следующем адресе — лишний сеанс с тем же ответом.
            слепые[str(domain).lower()] = True
        if настоящий.get("status") == "valid" and выдуманный.get("status") == "invalid":
            with self.catchall_lock:
                self.__dict__.setdefault("_behind_gateway_valid", set()).add(
                    str(original or email).strip().lower())
                self.__dict__.setdefault("_behind_gateway_domains", set()).add(
                    str(domain).lower())
            return {"status": "valid",
                    "reason": ("250 Microsoft 365 за %s принял адрес и отверг "
                               "выдуманный — ящик есть в каталоге организации"
                               % ("шлюзом %s" % gateway if gateway
                                  else "сервером домена, принимающим всех,")),
                    "proxy": proxy, "mx_record": host, "mx_records": [host],
                    "behind_gateway": gateway or "сервер домена", "control_rcpt": "rejected"}
        if настоящий.get("status") == "invalid" and выдуманный.get("status") == "invalid":
            # Не приговор (см. шапку): только пометка для владельца.
            result["reason"] = ("%s [Microsoft 365 домена этого ящика не знает — "
                                "это не приговор: ящик может жить на сервере "
                                "организации]" % result.get("reason", ""))
        return result
