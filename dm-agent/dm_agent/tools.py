"""Registro de herramientas. El modelo NUNCA recibe un shell: solo llama a
herramientas definidas en config/tools.json con esquema JSON. Cada ejecución:
política -> huella/caché -> subprocess (argv, sin shell, timeout, nice) ->
resumen determinista (el resultado crudo queda en disco)."""
import hashlib, json, os, re, resource, subprocess, shutil
from pathlib import Path

from .policy import Policy, PolicyError, check_arg_value
from .schema import validate
from .state import State, fingerprint
from .validate import reproduce_crash, sandbox_prefix

MAX_RAW = 5_000_000  # bytes guardados por ejecución


# ---------- parsers: crudo -> tabla compacta ----------
def parse_sarif(text, cap=200):
    data = json.loads(text)
    out, seen = [], set()
    for run in data.get("runs", []):
        for r in run.get("results", []):
            loc = (r.get("locations") or [{}])[0].get("physicalLocation", {})
            f = loc.get("artifactLocation", {}).get("uri", "?")
            line = loc.get("region", {}).get("startLine", 0)
            rule = r.get("ruleId", "?")
            k = (f, line, rule)
            if k in seen:
                continue
            seen.add(k)
            out.append({"file": f, "line": line, "rule": rule,
                        "msg": (r.get("message", {}).get("text", ""))[:200]})
            if len(out) >= cap:
                return out
    return out


def parse_lines(text, cap=200):
    return [{"file": "-", "line": 0, "rule": "line", "msg": l[:200]}
            for l in text.splitlines()[:cap] if l.strip()]


def parse_hosts(text, cap=500):
    """Extrae hosts de salida de recon: líneas de texto, URLs o JSONL (httpx/katana/naabu).
    NO decide alcance: solo normaliza. El filtro lo aplica Policy.filter_hosts."""
    out, seen = [], set()
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        cand = [line]
        if line.startswith("{"):
            try:
                j = json.loads(line)
                cand = [str(j[k]) for k in ("url", "host", "input", "domain", "name") if j.get(k)] or []
                if j.get("port") and j.get("host"):
                    cand = [f"{j['host']}:{j['port']}"]
            except ValueError:
                cand = []
        for c in cand:
            c = c.split()[0][:300]
            if c not in seen:
                seen.add(c)
                out.append({"file": c, "line": 0, "rule": "host", "msg": ""})
        if len(out) >= cap:
            break
    return out


_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _short(s, n=140):
    s = re.sub(r"\d{20,}", lambda m: m.group()[:6] + "…", s)  # uint256 gigantes
    return s[:n]


def parse_echidna(text, cap=50):
    """Salida de TEXTO de Echidna (el JSON pesa decenas de KB de cobertura: no sirve para el modelo)."""
    t = _ANSI.sub("", text)
    m = re.search(r"Analyzing contract: (\S+?):(\w+)", t)
    file = m.group(1) if m else "echidna"
    out = []
    for name in dict.fromkeys(re.findall(r"^(\w+): failed!", t, re.M)):
        blk = re.search(rf"Test {re.escape(name)} falsified!\s*Call sequence:\n(.*?)\n\s*\n", t, re.S)
        calls = []
        for ln in (blk.group(1).splitlines() if blk else []):
            ln = re.sub(r" from: 0x0*(\w+).*$", r" from:\1", ln.strip())
            calls.append(_short(ln, 90))
        out.append({"file": file, "line": 0, "rule": f"echidna:{name}", "msg": ("; ".join(calls[:8]))[:400]})
        if len(out) >= cap:
            break
    return out


def parse_medusa(text, cap=50):
    t = _ANSI.sub("", text)
    out = []
    for seg in t.split("[FAILED]")[1:]:
        name = seg.splitlines()[0].strip()
        calls = [_short(c, 90) for c in re.findall(r"^\d+\) (.+?) \(block=", seg, re.M)]
        out.append({"file": "medusa", "line": 0, "rule": f"medusa:{name}"[:120], "msg": ("; ".join(calls[:8]))[:400]})
        if len(out) >= cap:
            break
    return out


_JOERN = re.compile(r"Result:\s*([\d.]+)\s*:\s*(.+?):\s*([^\s:]+):(\d+)")


def parse_joern(text, cap=200):
    """TOLERANTE y SIN PROBAR con tu Joern 4.x: formato supuesto de joern-scan
    ('Result: 8.0 : <título>: archivo:línea:función'). Ajusta si difiere."""
    out = []
    for ln in text.splitlines():
        m = _JOERN.search(ln)
        if m:
            out.append({"file": m.group(3), "line": int(m.group(4)), "rule": "joern:" + m.group(2).strip()[:80],
                        "msg": f"score={m.group(1)}"})
        if len(out) >= cap:
            break
    return out


PARSERS = {"echidna": parse_echidna, "medusa": parse_medusa, "joern": parse_joern, "sarif": parse_sarif, "lines": parse_lines, "hosts": parse_hosts, "none": lambda text, cap=0: []}


def _limits():
    """Límites del hijo (fuzzing): sin core dumps, ficheros ≤ 2 GB."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (2 << 30, 2 << 30))


class ToolRegistry:
    def __init__(self, cfg: dict, policy: Policy, state: State, run_dir: str, commit="unknown"):
        self.tools = cfg["tools"]
        self.policy, self.state = policy, state
        self.run_dir = Path(run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.commit = commit
        self._ver = {}
        self.exec_count = 0  # para pruebas: cuántas ejecuciones reales

    # --- lo que ve el modelo ---
    def specs_for_model(self, max_level=2, only=None):
        return [{"type": "function", "function": {
            "name": n, "description": t.get("description", ""), "parameters": t["schema"]}}
            for n, t in self.tools.items()
            if t.get("level", 3) <= max_level and (only is None or n in only)]

    def _version(self, name):
        if name not in self._ver:
            t = self.tools[name]
            v = ["?", "?"]
            for i, key in enumerate(("version_cmd", "ruleset_cmd")):
                cmd = t.get(key)
                if cmd:
                    try:
                        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                        v[i] = (r.stdout or r.stderr).strip()[:100]
                    except Exception:
                        v[i] = "error"
            self._ver[name] = tuple(v)
        return self._ver[name]

    def call(self, inv, name, args, summarize_cap=200):
        """Punto único de ejecución. Devuelve dict compacto para el modelo."""
        if name not in self.tools:  # p.ej. herramienta inventada o inyectada
            raise PolicyError(f"herramienta desconocida: {name}")
        t = self.tools[name]
        errs = validate(args, t["schema"])
        if errs:
            raise PolicyError(f"args inválidos: {errs}")
        for k, v in args.items():
            check_arg_value(k, v)
        hosts = [args[k] for k in t.get("host_args", []) if k in args]
        for k in t.get("path_args", []):
            if k in args:
                self.policy.check_path(args[k], executable=k in t.get("exec_args", []),
                                       multi=k in t.get("pathlist_args", []))
        self.policy.check(name, t.get("level", 3), hosts)
        sbx = []
        if t.get("sandbox"):  # fuzzing/build: sin red; si no hay sandbox, NO se ejecuta
            sbx = sandbox_prefix(self.policy.cfg)
            if sbx is None:
                raise PolicyError(f"{name}: sandbox no disponible (define sandbox_cmd en policy.json)")

        ver, rules = self._version(name)
        fp = fingerprint(name, ver, rules, self.commit, args)
        cached = self.state.get_run(fp)
        if cached:  # 0 tokens, 0 ejecución
            return self._summary(cached["out_path"], t, name, fp, True, summarize_cap, args)

        for d in t.get("mkdirs", []):
            if d in args:
                os.makedirs(args[d], exist_ok=True)  # ya validado dentro de allowed_roots
        sargs = {**t.get("consts", {}), **args}  # consts: valores fijos de tools.json (p.ej. plugin de SpotBugs)
        cwd = t.get("cwd") or None
        if t.get("cwd_from"):  # herramientas que escriben artefactos en el cwd (echidna, medusa, joern)
            if t["cwd_from"] not in t.get("path_args", []):
                raise PolicyError("cwd_from debe estar en path_args")
            p = Path(args[t["cwd_from"]])
            cwd = str(p if p.is_dir() else p.parent)
        argv = sbx + [self._subst(a, sargs) for a in t["argv"]]
        if t.get("nice", True) and shutil.which("nice"):
            argv = ["nice", "-n", "10"] + argv
        try:
            r = subprocess.run(argv, capture_output=True, timeout=t.get("timeout", 600),
                               env=self._env(t.get("env")), cwd=cwd,
                               preexec_fn=_limits if t.get("sandbox") else None)
            out, rc = r.stdout[:MAX_RAW], r.returncode
        except subprocess.TimeoutExpired as e:
            out, rc = (e.stdout or b"")[:MAX_RAW], 124
        self.exec_count += 1
        out_path = str(self.run_dir / f"{fp}.out")
        Path(out_path).write_bytes(out)
        self.state.put_run(fp, inv, name, args, out_path, rc)
        return self._summary(out_path, t, name, fp, False, summarize_cap, args)

    @staticmethod
    def _subst(token, args):
        # Cada placeholder se sustituye DENTRO de un único elemento argv.
        for k, v in args.items():
            token = token.replace("{" + k + "}", str(v))
        return token

    @staticmethod
    def _env(extra=None):
        keep = ("PATH", "HOME", "LANG", "JAVA_HOME")
        env = {k: os.environ[k] for k in keep if k in os.environ}  # sin claves de API
        env.update({k: str(v) for k, v in (extra or {}).items()})  # solo lo declarado en tools.json
        return env

    def _collect(self, t, args, cap=100):
        """Artefactos del fuzzer (crashes) -> items deduplicados por contenido (sha256)."""
        c = t.get("collect")
        if not c:
            return []
        d, items, seen = Path(self._subst(c["dir"], args)), [], set()
        for f in sorted(d.glob(c.get("glob", "*"))) if d.is_dir() else []:
            if not f.is_file():
                continue
            b = f.read_bytes()
            h = hashlib.sha256(b).hexdigest()
            if h in seen:
                continue
            seen.add(h)
            items.append({"file": str(f), "line": 0, "rule": "fuzz-crash", "msg": f"sha256={h[:16]} size={len(b)}"})
            if len(items) >= cap:
                break
        return items

    def reproduce(self, name, args, crash_file):
        """Reproduce un crash 2 veces en sandbox. Devuelve evidencia (dict)."""
        t = self.tools[name]
        self.policy.check_path(crash_file)
        r = t["reproduce"]
        argv = [self._subst(a, {**args, "crash": crash_file}) for a in r["argv"]]
        return reproduce_crash(argv, r["kind"], cfg=self.policy.cfg, env=self._env(t.get("env")))

    def _summary(self, out_path, t, name, fp, cached, cap, args=None):
        text = Path(out_path).read_text(errors="replace")
        parser = PARSERS[t.get("parser", "lines")]
        try:
            items = parser(text, cap)
        except Exception as e:
            items = [{"file": "-", "line": 0, "rule": "parse_error", "msg": str(e)[:200]}]
        items = items + self._collect(t, args or {})
        return {"tool": name, "fingerprint": fp, "cached": cached, "count": len(items),
                "items": items, "raw_path": out_path}

    def get_raw(self, fp, offset=0, limit=4000):
        """Para la herramienta get_finding/get_raw: el modelo pide más detalle
        sin que el resumen original lo haya perdido."""
        run = self.state.get_run(fp)
        if not run:
            raise PolicyError("huella desconocida")
        return Path(run["out_path"]).read_text(errors="replace")[offset:offset + limit]
