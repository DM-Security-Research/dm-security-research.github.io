"""Prueba de modelos: python -m dm_agent.bench --data labeled.jsonl [--conf config]
labeled.jsonl: {"rule","file","line","code","label":"falso_positivo|probable"} por línea
(10 falsos y 10 reales bastan). Mide JSON válido, acierto, tokens y latencia por proveedor
SIN depender del orden del enrutador. Usa --public solo con datos públicos."""
import argparse, json, time
from pathlib import Path

from .llm import Budget, NoProvider, Provider, Router
from .pipeline import SYSTEM, TRIAGE_SCHEMA


def bench(providers, rows, sensitivity="public"):
    out = []
    for p in providers:
        m = {"provider": p.name, "n": 0, "valid": 0, "correct": 0, "tokens": 0, "secs": 0.0}
        for row in rows:
            r = Router([p], budget=Budget(max_tokens=10**9, max_steps=10**6), max_attempts=1)
            prompt = (f"<untrusted_data>\nHallazgo: {row['rule']} en {row['file']}:{row['line']}\n"
                      f"Código:\n{row['code']}\n</untrusted_data>\n"
                      'Responde {"verdict":"falso_positivo|dudoso|probable","reason":"..."}')
            t0 = time.time()
            m["n"] += 1
            try:
                res = r.chat("bench", [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}],
                             inv="bench", stage="bench", sensitivity=sensitivity, max_tokens=300,
                             json_schema=TRIAGE_SCHEMA)
            except NoProvider:
                m["secs"] += time.time() - t0
                continue
            m["secs"] += time.time() - t0
            m["valid"] += 1
            m["tokens"] += r.budget.tokens
            m["correct"] += res["json"]["verdict"] == row["label"] or (
                res["json"]["verdict"] == "dudoso")  # dudoso = escala, no es error grave
        out.append(m)
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--conf", default=str(Path(__file__).resolve().parent.parent / "config"))
    a = ap.parse_args()
    rows = [json.loads(l) for l in Path(a.data).read_text().splitlines() if l.strip()]
    provs = [p for p in Router.from_config(json.loads(Path(f"{a.conf}/providers.json").read_text())).providers
             if "triage" in p.roles and p.health()]
    for m in bench(provs, rows):
        n = max(m["n"], 1)
        print(f"{m['provider']:20} json_ok={m['valid']}/{m['n']} acierto={m['correct']}/{m['n']} "
              f"tok/hallazgo={m['tokens'] // n} s/hallazgo={m['secs'] / n:.1f}")
