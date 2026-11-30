"""Tabla de programas de Immunefi desde su listado público (1 sola petición; datos embebidos en la página).
Uso: python3 research/immunefi_programs.py OUT_DIR
Campos: recompensa máxima, lenguajes, ecosistema, fecha de lanzamiento/actualización, KYC, PoC requerido y etiquetas
('Paid Recently' = la propia plataforma marca pagos recientes). NO hay tiempos de resolución en esta fuente."""
import csv, json, sys, urllib.request
from pathlib import Path

URL = "https://immunefi.com/bug-bounty/"
UA = "dm-security-research/1.0 (public program metrics; low rate)"


def J(x):
    return ",".join(x or [])  # las etiquetas pueden venir null


def main():
    out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
    html = urllib.request.urlopen(urllib.request.Request(URL, headers={"User-Agent": UA}), timeout=60).read().decode("utf-8", "replace")
    t = html.replace('\\"', '"')
    i = t.find('"bounties":[')
    if i < 0:
        sys.exit("formato de página cambiado: no encuentro el listado")
    arr, _ = json.JSONDecoder().raw_decode(t[i + len('"bounties":'):])
    rows = []
    for b in arr:
        tg = b.get("tags") or {}
        rows.append({"proyecto": b.get("project"), "slug": b.get("slug"), "max_usd": b.get("maxBounty"),
                     "lenguajes": J(tg.get("language")), "ecosistema": J(tg.get("ecosystem")),
                     "tipo": J(tg.get("programType")), "lanzado": (b.get("launchDate") or "")[:10],
                     "actualizado": (b.get("updatedDate") or "")[:10], "pausado": bool(b.get("pausedAt")),
                     "kyc": b.get("kyc"), "poc": b.get("proofOfConceptType"), "solo_invitacion": b.get("inviteOnly"),
                     "pagos_recientes": "Paid Recently" in (tg.get("featured") or []),
                     "url": "https://immunefi.com" + (b.get("url") or "")})
    with open(out / "immunefi.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    print(len(rows), "programas")


if __name__ == "__main__":
    main()
