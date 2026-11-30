"""Enrutador de proveedores intercambiables (API compatible con OpenAI + comandos
locales como Codex CLI). Respaldo ante 429/5xx, límite de tasa, validación de
tool calls con reintento y cambio de modelo, enrutado por sensibilidad."""
import json, os, subprocess, threading, time, urllib.request, urllib.error

from .policy import provider_allowed
from .redact import redact
from .schema import validate


class NoProvider(Exception):
    pass


class BudgetExceeded(Exception):
    pass


class Budget:
    def __init__(self, max_tokens=200_000, max_steps=200):
        self.max_tokens, self.max_steps = max_tokens, max_steps
        self.tokens = self.steps = 0

    def step(self):
        self.steps += 1
        if self.steps > self.max_steps:
            raise BudgetExceeded("máximo de pasos")
        if self.tokens >= self.max_tokens:
            raise BudgetExceeded("máximo de tokens")

    def add(self, n):
        self.tokens += n


class RateLimiter:
    """Token bucket: rpm solicitudes por minuto."""
    def __init__(self, rpm, clock=time.monotonic, sleep=time.sleep):
        self.interval = 60.0 / rpm if rpm else 0
        self.next = 0.0
        self.lock = threading.Lock()
        self.clock, self.sleep = clock, sleep

    def wait(self):
        with self.lock:
            now = self.clock()
            delay = max(0.0, self.next - now)
            self.next = max(now, self.next) + self.interval
        if delay:
            self.sleep(delay)


def http_transport(url, headers, body, timeout=120):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read()[:300].decode("utf-8", "replace")}
    except Exception as e:  # red caída, timeout, DNS
        return 0, {"error": str(e)}


class Provider:
    def __init__(self, cfg, transport=http_transport, sleep=time.sleep):
        self.name, self.cfg = cfg["name"], cfg
        self.type = cfg.get("type", "openai")
        self.model = cfg.get("model", "")
        self.roles = cfg.get("roles", [])
        self.data_policy = cfg.get("data_policy", "unknown")
        self.supports_tools = cfg.get("supports_tools", True)
        self.limiter = RateLimiter(cfg.get("rpm", 30), sleep=sleep)
        self.transport = transport
        self.healthy = True

    def call(self, messages, tools, max_tokens):
        self.limiter.wait()
        if self.type == "cmd":
            prompt = "\n\n".join(f"[{m['role']}]\n{m['content']}" for m in messages)
            r = subprocess.run(self.cfg["argv"], input=prompt, capture_output=True,
                               text=True, timeout=self.cfg.get("timeout", 600))
            if r.returncode != 0:
                return 500, {"error": r.stderr[:300]}
            est = (len(prompt) + len(r.stdout)) // 4
            return 200, {"choices": [{"message": {"content": r.stdout}}],
                         "usage": {"prompt_tokens": len(prompt) // 4, "completion_tokens": est}}
        key = os.environ.get(self.cfg.get("api_key_env", ""), "")
        body = {"model": self.model, "messages": messages, "max_tokens": max_tokens,
                "temperature": self.cfg.get("temperature", 0.1)}
        body.update(self.cfg.get("extra_body", {}))  # p.ej. desactivar razonamiento
        if tools and self.supports_tools:
            body["tools"] = tools
        return self.transport(self.cfg["base_url"].rstrip("/") + "/chat/completions",
                              {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, body)

    def health(self):
        """Comprueba que el modelo exista en /models (los catálogos gratuitos cambian)."""
        if self.type != "openai":
            return True
        try:
            req = urllib.request.Request(self.cfg["base_url"].rstrip("/") + "/models",
                headers={"Authorization": f"Bearer {os.environ.get(self.cfg.get('api_key_env',''), '')}"})
            with urllib.request.urlopen(req, timeout=20) as r:
                ids = {m["id"] for m in json.loads(r.read()).get("data", [])}
            self.healthy = self.model in ids
        except Exception:
            self.healthy = False
        return self.healthy


def extract_json(text):
    """Primer objeto JSON equilibrado en el texto (tolera ```json y texto extra)."""
    s = text.find("{")
    while s != -1:
        depth = 0
        for i in range(s, len(text)):
            c = text[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(text[s:i + 1])
                    except ValueError:
                        break
        s = text.find("{", s + 1)
    return None


class Router:
    def __init__(self, providers, state=None, budget=None, sleep=time.sleep, max_attempts=2):
        self.providers = providers
        self.state, self.budget = state, budget or Budget()
        self.sleep, self.max_attempts = sleep, max_attempts

    @classmethod
    def from_config(cls, cfg, **kw):
        tr = kw.pop("transport", http_transport)
        sleep = kw.get("sleep", time.sleep)
        return cls([Provider(p, tr, sleep) for p in cfg["providers"]], **kw)

    def candidates(self, role, sensitivity, need_tools=False):
        c = [p for p in self.providers if role in p.roles and p.healthy
             and provider_allowed(sensitivity, p.data_policy)
             and (p.supports_tools or not need_tools)]
        if not c:
            raise NoProvider(f"ningún proveedor para rol={role} sensibilidad={sensitivity}")
        return c

    def chat(self, role, messages, *, inv, stage, sensitivity="confidential",
             tools=None, max_tokens=800, json_schema=None, tool_schemas=None):
        """Devuelve dict {content, json, tool_calls, model}. json_schema: valida la
        respuesta como JSON; tool_schemas {nombre: schema}: valida tool calls.
        Respuesta inválida => reintento; tras max_attempts, siguiente proveedor."""
        # Segunda barrera de confidencialidad: SIEMPRE redactar antes de enviar.
        msgs = [{"role": m["role"], "content": redact(m["content"])[0]} for m in messages]
        last_err = "?"
        for p in self.candidates(role, sensitivity, need_tools=bool(tools)):
            for attempt in range(self.max_attempts):
                self.budget.step()
                status, resp = p.call(msgs, tools, max_tokens)
                if status in (429, 500, 502, 503, 504, 0, 404):
                    last_err = f"{p.name}:{status}"
                    if status == 429:
                        self.sleep(min(2 ** attempt, 8))
                        continue
                    break  # error del proveedor: pasar al siguiente
                if status != 200:
                    last_err = f"{p.name}:{status}"
                    break
                usage = resp.get("usage", {})
                pt, ct = usage.get("prompt_tokens", 0), usage.get("completion_tokens", 0)
                self.budget.add(pt + ct)
                if self.state:
                    self.state.add_usage(inv, stage, p.name, pt, ct)
                msg = resp["choices"][0]["message"]
                out = {"content": msg.get("content") or "", "model": p.name,
                       "json": None, "tool_calls": []}
                bad = None
                for tc in msg.get("tool_calls") or []:
                    fn = tc.get("function", {})
                    try:
                        raw = fn.get("arguments") or "{}"
                        a = raw if isinstance(raw, dict) else json.loads(raw)
                    except ValueError:
                        bad = "tool call con JSON roto"
                        break
                    sch = (tool_schemas or {}).get(fn.get("name"))
                    if sch is None:
                        bad = f"tool desconocida {fn.get('name')}"
                        break
                    e = validate(a, sch)
                    if e:
                        bad = f"args inválidos {e}"
                        break
                    out["tool_calls"].append({"name": fn["name"], "args": a})
                if not bad and json_schema is not None:
                    j = extract_json(out["content"])
                    if j is None or validate(j, json_schema):
                        bad = "JSON de respuesta inválido"
                    else:
                        out["json"] = j
                if not bad:
                    return out
                last_err = f"{p.name}: {bad}"
        raise NoProvider(f"todos los proveedores fallaron ({last_err})")
