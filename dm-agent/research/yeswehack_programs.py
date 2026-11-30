"""Tabla de programas PÚBLICOS de YesWeHack (API pública, sin autenticación).
Uso: python3 research/yeswehack_programs.py OUT_DIR [--sleep 1.0]
Respeta al servicio: 1 petición/s, caché en disco, User-Agent identificable, solo datos públicos.
Genera OUT_DIR/yeswehack.csv y OUT_DIR/yeswehack.md. Los campos que la API deja en null no se inventan."""
import argparse, csv, json, time, urllib.request
from pathlib import Path

BASE = "https://api.yeswehack.com"
UA = "dm-security-research/1.0 (public program metrics; low rate)"


def get(path, cache, sleep):
    f = cache / (path.strip("/").replace("/", "_").replace("?", "_").replace("&", "_").replace("=", "_") + ".json")
    if f.exists():
        return json.loads(f.read_text())
    time.sleep(sleep)
    with urllib.request.urlopen(urllib.request.Request(BASE + path, headers={"User-Agent": UA}), timeout=40) as r:
        data = json.loads(r.read())
    f.write_text(json.dumps(data))
    return data


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("out"); ap.add_argument("--sleep", type=float, default=1.0)
    a = ap.parse_args()
    out = Path(a.out); cache = out / "cache"; cache.mkdir(parents=True, exist_ok=True)
    items = get("/programs?page=1&resultsPerPage=50", cache, a.sleep)["items"]
    rows = []
    for p in items:
        d = get(f"/programs/{p['slug']}", cache, a.sleep)
        st = d.get("stats") or {}
        types = sorted({s.get("scope_type", "?") for s in d.get("scopes", [])})
        grid = d.get("reward_grid_default") or {}
        crit = (d.get("reward_grid_critical") or {}).get("bounty_critical")
        rows.append({
            "programa": p["title"][:60], "slug": p["slug"], "area": p["activity_area"], "pais": p["country"],
            "tipo": p["type"], "paga": p["bounty"], "reportes_total": p["reports_count"],
            "reportes_7d": st.get("total_reports_last7_days"), "reportes_mes": st.get("total_reports_current_month"),
            "resp_1ra_(unidad sin confirmar)": p["average_first_response_time"],
            "min_usd": p["bounty_reward_min"], "max_usd": p["bounty_reward_max"], "critica_usd": crit,
            "alcances": ",".join(types), "n_alcances": p["scopes_count"], "actualizado": (p["last_update_at"] or "")[:10],
            "url": f"https://yeswehack.com/programs/{p['slug']}"})
    with open(out / "yeswehack.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    rows.sort(key=lambda r: (-(r["reportes_7d"] or 0), -(r["max_usd"] or 0)))
    lines = ["| Programa | Área | Reportes (total / 7d) | Recompensa USD | Alcances |", "|---|---|---|---|---|"]
    for r in rows:
        if r["paga"]:
            lines.append(f"| [{r['programa']}]({r['url']}) | {r['area']} | {r['reportes_total']} / {r['reportes_7d']} | "
                         f"{r['min_usd']}–{r['max_usd']} | {r['alcances']} |")
    (out / "yeswehack.md").write_text("\n".join(lines))
    print(len(rows), "programas;", sum(1 for r in rows if r["paga"]), "con recompensa")


if __name__ == "__main__":
    main()
