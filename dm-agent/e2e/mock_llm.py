"""MODELO SIMULADO (NO es una IA): servidor compatible con OpenAI para ejercitar la ruta HTTP real
del enrutador sin claves. Decide por una regla trivial para que el flujo sea determinista.
En producción se sustituye por NVIDIA/Groq/etc. en providers.json."""
import json, threading
from http.server import BaseHTTPRequestHandler, HTTPServer


class H(BaseHTTPRequestHandler):
    log = []

    def log_message(self, *a): pass

    def _send(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def do_GET(self):
        self._send({"data": [{"id": "mock-triage"}]})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        user = body["messages"][-1]["content"]
        H.log.append(body)
        if body.get("tools"):
            return self._tool_turn(body)
        if '"hypothesis"' in user:
            out = {"hypothesis": "n controlado por la entrada desborda buf[16] en la pila",
                   "entry": "primer byte del fichero de entrada", "sink": "memcpy(buf, data+1, n)"}
        elif any(w in next((l for l in user.splitlines() if l.startswith("Hallazgo:")), "") for w in ("low-level-calls", "reentrancy")):
            out = {"verdict": "dudoso", "reason": "requiere revisar el flujo de estado"}
        elif any(w in next((l for l in user.splitlines() if l.startswith("Hallazgo:")), "") for w in ("arbitrary-send", "COMMAND_INJECTION", "SQL_INJECTION")):
            out = {"verdict": "probable", "reason": "sink peligroso alcanzable"}
        elif "memcpy-variable-size" in next((l for l in user.splitlines() if l.startswith("Hallazgo:")), ""):
            out = {"verdict": "probable", "reason": "memcpy con n controlado y buffer de 16 bytes"}
        else:
            out = {"verdict": "falso_positivo", "reason": "strcpy con literal constante hacia buffer mayor"}
        self._send({"choices": [{"message": {"content": json.dumps(out)}}],
                    "usage": {"prompt_tokens": len(user) // 4, "completion_tokens": 40}})


    def _tool_turn(self, body):
        """Turno de tool calling simulado: 1) read_code 2) slither_scan (solo .sol) 3) conclude."""
        msgs = body["messages"]
        first = next(m["content"] for m in msgs if m["role"] == "user")
        line = next((l for l in first.splitlines() if l.startswith("Hallazgo dudoso:")), "")
        loc = line.split(" en ")[-1].split(" (")[0]
        file, _, ln = loc.rpartition(":")
        results = [m for m in msgs if m["role"] == "user" and m["content"].startswith("<untrusted_data>RESULT")]
        names = {t["function"]["name"] for t in body["tools"]}
        if not results:
            call = {"name": "read_code", "arguments": json.dumps({"path": file, "line": int(ln or 1)})}
        elif len(results) == 1 and file.endswith(".sol") and "slither_scan" in names:
            import os
            call = {"name": "slither_scan", "arguments": json.dumps({"path": os.environ["LAB_SOL"]})}
        else:
            reent = "reentrancy" in line
            call = {"name": "conclude", "arguments": json.dumps({
                "verdict": "probable" if reent else "falso_positivo",
                "reason": "estado actualizado tras la llamada externa" if reent else "llamada de bajo nivel con retorno comprobado",
                "hypothesis": "reentrancia en withdraw() antes de actualizar balances" if reent else ""})}
        self._send({"choices": [{"message": {"content": None, "tool_calls": [{"id": "c1", "type": "function", "function": call}]}}],
                    "usage": {"prompt_tokens": 300, "completion_tokens": 30}})


def start(port=0):
    srv = HTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
