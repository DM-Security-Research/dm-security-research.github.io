"""Motor de políticas. Las reglas viven en CÓDIGO, no en el prompt.
Niveles: L0 lectura/SAST, L1 build/fuzz/PoC local en sandbox,
L2 red hacia hosts de la lista blanca, L3 todo lo demás -> aprobación manual."""
import ipaddress, os, re
from urllib.parse import urlsplit

SENS_ORDER = {"public": 0, "private": 1, "confidential": 2}
# Qué políticas de datos acepta cada sensibilidad.
SENS_ALLOWED_POLICY = {
    "public": {"may_train", "unknown", "no_train", "local"},
    "private": {"no_train", "local"},
    "confidential": {"no_train", "local"},
}


_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


class PolicyError(Exception):
    pass


def host_of(value: str):
    """Extrae el host real de URL / host:puerto / IP. Rechaza trucos con userinfo
    (http://permitido.com@malo.com) usando el parser, no regex."""
    v = value.strip()
    if "://" not in v:
        v = "//" + v
    parts = urlsplit(v)
    if parts.username or parts.password:
        raise PolicyError(f"userinfo en URL no permitido: {value!r}")
    host = parts.hostname
    if not host:
        raise PolicyError(f"host no interpretable: {value!r}")
    host = host.lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        # Solo nombres DNS bien formados: evita 'x;a.lab.test', '-oX.lab.test', etc.
        if not all(_LABEL.match(l) for l in host.split(".")):
            raise PolicyError(f"nombre de host inválido: {value!r}")
    return host


class Policy:
    def __init__(self, cfg: dict, approver=None):
        self.allowed_names = [h.lower() for h in cfg.get("allowed_hosts", [])]
        self.allowed_nets = []
        for n in cfg.get("allowed_cidrs", []):
            self.allowed_nets.append(ipaddress.ip_network(n, strict=False))
        self.cfg = cfg
        self.roots = [os.path.realpath(r) for r in cfg.get("allowed_roots", [])]
        self.max_auto_level = cfg.get("max_auto_level", 2)
        self.approver = approver or (lambda prompt: False)  # sin TTY: denegar
        self.audit = []  # registro de decisiones

    # --- hosts ---
    def host_allowed(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        try:
            ip = ipaddress.ip_address(host)
            return any(ip in net for net in self.allowed_nets)
        except ValueError:
            pass
        for a in self.allowed_names:
            if a.startswith("*."):
                if host.endswith(a[1:]) and host != a[2:]:
                    return True
            elif host == a:
                return True
        return False

    def filter_hosts(self, hosts):
        """Filtra hosts DESCUBIERTOS (Subfinder/Amass/Katana...) antes de
        pasarlos a la siguiente herramienta. Devuelve (permitidos, descartados)."""
        keep, drop = [], []
        for h in hosts:
            try:
                n = host_of(h)
            except PolicyError:
                drop.append(h)
                continue
            if not self.host_allowed(n):
                drop.append(h)
            elif n not in keep:
                keep.append(n)  # normalizado a host: URL y host sueltos no se duplican
        return keep, drop

    # --- decisión ---
    def check(self, tool_name, level, host_values=()):
        """Lanza PolicyError si no se permite. L3 o nivel > auto => aprobación."""
        for v in host_values:
            h = host_of(v)
            if not self.host_allowed(h):
                self._log(tool_name, level, "DENY", f"host fuera de alcance: {h}")
                raise PolicyError(f"host fuera de alcance: {h}")
        if level > self.max_auto_level:
            if not self.approver(f"Aprobar {tool_name} (nivel L{level}) hosts={list(host_values)}?"):
                self._log(tool_name, level, "DENY", "sin aprobación manual")
                raise PolicyError(f"{tool_name}: nivel L{level} requiere aprobación manual")
            self._log(tool_name, level, "APPROVED", "manual")
            return
        self._log(tool_name, level, "ALLOW", "")

    def check_path(self, value, executable=False, multi=False):
        """El modelo solo puede tocar rutas DENTRO de allowed_roots (resueltas con
        realpath: bloquea '..' y symlinks que escapan). Con executable=True exige
        un fichero ejecutable: evita que el fuzzer lance /bin/sh u otro binario ajeno."""
        if not self.roots:
            raise PolicyError("allowed_roots vacío: rutas no permitidas")
        for part in (str(value).split(os.pathsep) if multi else [str(value)]):  # multi: classpath
            rp = os.path.realpath(part)
            if not any(rp == r or rp.startswith(r + os.sep) for r in self.roots):
                self._log("path", 1, "DENY", rp)
                raise PolicyError(f"ruta fuera de allowed_roots: {part!r}")
            if executable and not (os.path.isfile(rp) and os.access(rp, os.X_OK)):
                raise PolicyError(f"no es un ejecutable: {part!r}")
        return True

    def _log(self, tool, level, verdict, why):
        self.audit.append({"tool": tool, "level": level, "verdict": verdict, "why": why})


def provider_allowed(sensitivity: str, data_policy: str) -> bool:
    return data_policy in SENS_ALLOWED_POLICY[sensitivity]


_SAFE_VALUE = re.compile(r"^[^\x00\n\r]*$")


def check_arg_value(name, value):
    """Defensa contra inyección de argumentos: un valor que empieza por '-'
    podría ser interpretado como opción por la herramienta."""
    if isinstance(value, str):
        if value.startswith("-"):
            raise PolicyError(f"argumento {name!r} no puede empezar por '-'")
        if not _SAFE_VALUE.match(value):
            raise PolicyError(f"argumento {name!r} con caracteres de control")
