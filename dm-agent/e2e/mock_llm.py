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
        if '"hypothesis"' in user:
            out = {"hypothesis": "n controlado por la entrada desborda buf[16] en la pila",
                   "entry": "primer byte del fichero de entrada", "sink": "memcpy(buf, data+1, n)"}
        elif "memcpy-variable-size" in next((l for l in user.splitlines() if l.startswith("Hallazgo:")), ""):
            out = {"verdict": "probable", "reason": "memcpy con n controlado y buffer de 16 bytes"}
        else:
            out = {"verdict": "falso_positivo", "reason": "strcpy con literal constante hacia buffer mayor"}
        self._send({"choices": [{"message": {"content": json.dumps(out)}}],
                    "usage": {"prompt_tokens": len(user) // 4, "completion_tokens": 40}})


def start(port=0):
    srv = HTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
