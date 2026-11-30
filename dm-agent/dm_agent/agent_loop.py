"""Ciclo AUTÓNOMO y ACOTADO de tool calling para investigar UN hallazgo.
El modelo elige qué herramienta llamar (solo las ofrecidas), ve resultados compactos
y termina con `conclude`. Garantías en CÓDIGO: pasos máximos, bloqueos máximos
(señal de inyección), llamadas repetidas no se re-ejecutan, resultados antiguos se
compactan, todo pasa por ToolRegistry (política, huella, sandbox)."""
import json
from pathlib import Path

from .llm import BudgetExceeded, NoProvider, extract_json
from .pipeline import SYSTEM, context_lines
from .policy import PolicyError
from .schema import validate

CONCLUDE = {"type": "object", "required": ["verdict", "reason"], "additionalProperties": False,
            "properties": {"verdict": {"type": "string", "enum": ["falso_positivo", "dudoso", "probable"]},
                           "reason": {"type": "string", "maxLength": 500},
                           "hypothesis": {"type": "string", "maxLength": 1500}}}
READ_CODE = {"type": "object", "required": ["path", "line"], "additionalProperties": False,
             "properties": {"path": {"type": "string", "maxLength": 300}, "line": {"type": "integer", "minimum": 1},
                            "radius": {"type": "integer", "minimum": 1, "maximum": 60}}}
GET_RAW = {"type": "object", "required": ["fingerprint"], "additionalProperties": False,
           "properties": {"fingerprint": {"type": "string", "maxLength": 64}, "offset": {"type": "integer", "minimum": 0},
                          "limit": {"type": "integer", "minimum": 1, "maximum": 4000}}}
PSEUDO = {
    "read_code": ("Lee líneas de código del objetivo alrededor de una línea.", READ_CODE),
    "get_raw": ("Lee más salida cruda de una ejecución previa por su fingerprint.", GET_RAW),
    "conclude": ("TERMINA la investigación con un veredicto. Llámala cuando tengas evidencia suficiente.", CONCLUDE),
}


class Investigator:
    def __init__(self, inv, target_dir, state, registry, router, sensitivity, scope_md="",
                 tools=None, max_steps=8, max_blocked=3, result_chars=2500, keep_full=3):
        self.inv, self.target, self.state = inv, target_dir, state
        self.reg, self.router, self.sens = registry, router, sensitivity
        self.scope = scope_md[:3000]
        # Por defecto SOLO análisis estático (nivel 0). Red/fuzzing hay que habilitarlos por nombre.
        names = tools if tools is not None else [n for n, t in registry.tools.items() if t.get("level", 3) == 0]
        names = [n for n in names if n in registry.tools]
        self.tool_names = names
        self.max_steps, self.max_blocked = max_steps, max_blocked
        self.result_chars, self.keep_full = result_chars, keep_full
        self.specs = registry.specs_for_model(max_level=9, only=names) + [
            {"type": "function", "function": {"name": n, "description": d, "parameters": s}}
            for n, (d, s) in PSEUDO.items()]
        self.schemas = {n: registry.tools[n]["schema"] for n in names}
        self.schemas.update({n: s for n, (_, s) in PSEUDO.items()})

    # ---- ejecución de una llamada ----
    def _run(self, name, args):
        if name == "read_code":
            txt = context_lines(self.target, args["path"], args["line"], radius=args.get("radius", 25))
            if not txt:
                raise PolicyError("archivo fuera del objetivo o inexistente")
            return txt, None
        if name == "get_raw":
            return self.reg.get_raw(args["fingerprint"], args.get("offset", 0), args.get("limit", 2000)), None
        res = self.reg.call(self.inv, name, args)
        lines = [f"{i['file']}:{i['line']} {i['rule']} {i['msg']}".strip() for i in res["items"][:15]]
        head = f"{res['count']} resultado(s), fingerprint={res['fingerprint'][:16]} cached={res['cached']}"
        return head + "\n" + "\n".join(lines), res["fingerprint"]

    def _trim(self, text):
        return text if len(text) <= self.result_chars else text[:self.result_chars] + "\n[…recortado; usa get_raw]"

    @staticmethod
    def _compact(msgs, keep_full):
        """Resultados antiguos -> una línea. Mantiene el contexto (y los tokens) acotados."""
        idx = [i for i, m in enumerate(msgs) if m["role"] == "user" and m["content"].startswith("<untrusted_data>RESULT")]
        for i in idx[:-keep_full]:
            first = msgs[i]["content"].split("\n", 2)[1] if "\n" in msgs[i]["content"] else ""
            msgs[i] = {"role": "user", "content": f"<untrusted_data>RESULT (omitido por antigüedad) {first[:100]}</untrusted_data>"}

    def investigate(self, f):
        """f: fila de findings. Devuelve {verdict, reason, hypothesis, steps, stop}."""
        ctx = context_lines(self.target, f["file"], f["line"], radius=20)
        msgs = [{"role": "system", "content": SYSTEM + " Puedes llamar herramientas; termina SIEMPRE con conclude."},
                {"role": "user", "content": (
                    f"SCOPE.md:\n{self.scope}\n\n<untrusted_data>\nHallazgo dudoso: {f['rule']} en {f['file']}:{f['line']} "
                    f"(herramientas: {f['tools']})\nMensaje: {f['msg']}\nCódigo:\n{ctx}\n</untrusted_data>\n"
                    f"Investiga con las herramientas ({', '.join(self.tool_names + ['read_code'])}) y llama a conclude.")}]
        seen, blocked, nudged, steps = {}, 0, False, 0
        out = {"verdict": "dudoso", "reason": f"sin conclusión en {self.max_steps} pasos", "hypothesis": None, "steps": 0,
               "stop": "max_steps"}
        for _ in range(self.max_steps):
            steps += 1
            try:
                r = self.router.chat("reason", msgs, inv=self.inv, stage="investigate", sensitivity=self.sens,
                                     tools=self.specs, tool_schemas=self.schemas, max_tokens=700)
            except NoProvider as e:
                out.update(reason=f"modelo sin llamadas válidas: {e}"[:300], stop="no_provider")
                break
            calls = r["tool_calls"][:2]  # máx. 2 llamadas por turno
            if not calls:
                j = extract_json(r["content"])
                if j is not None and not validate(j, CONCLUDE):
                    out.update(j, hypothesis=j.get("hypothesis"), stop="concluded")
                    break
                if nudged:
                    out.update(reason="el modelo no usó herramientas ni concluyó", stop="no_calls")
                    break
                nudged = True
                msgs += [{"role": "assistant", "content": r["content"][:500]},
                         {"role": "user", "content": "Usa una herramienta o llama a conclude."}]
                continue
            concluded = False
            for c in calls:
                name, args = c["name"], c["args"]
                if name == "conclude":
                    out.update(args, hypothesis=args.get("hypothesis"), stop="concluded")
                    concluded = True
                    break
                key = json.dumps([name, args], sort_keys=True)
                if key in seen:  # no se vuelve a ejecutar ni a gastar
                    result = "Llamada repetida: " + seen[key][:200]
                else:
                    try:
                        text, fp = self._run(name, args)
                        result = self._trim(text)
                        seen[key] = result.split("\n")[0]
                    except PolicyError as e:
                        blocked += 1
                        result = f"BLOQUEADO: {e}"
                        seen[key] = result
                    except (OSError, KeyError, ValueError) as e:
                        result = f"ERROR: {type(e).__name__}"
                    self.state.add_trace(self.inv, f["id"], steps, name, args, result[:300])
                msgs += [{"role": "assistant", "content": f"[tool_call] {name} {json.dumps(args)[:300]}"},
                         {"role": "user", "content": f"<untrusted_data>RESULT {name}\n{result}\n</untrusted_data>"}]
            if concluded:
                break
            if blocked >= self.max_blocked:  # muchos bloqueos = comportamiento sospechoso (¿inyección?)
                out.update(reason=f"abortado: {blocked} llamadas bloqueadas por política (¿inyección?)", stop="blocked")
                break
            self._compact(msgs, self.keep_full)
        out["steps"] = steps
        out["reason"] = str(out.get("reason", ""))[:500]
        return out
