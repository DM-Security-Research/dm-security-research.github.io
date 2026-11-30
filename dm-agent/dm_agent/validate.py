"""Validador INDEPENDIENTE del modelo. Solo este módulo puede dar 'validado'.
El PoC corre N veces en directorios limpios, sin red (unshare -n si existe),
y debe cumplir un oráculo objetivo en TODAS las ejecuciones y de forma
consistente. Un PoC que 'sale 0' sin cumplir el oráculo NO valida nada."""
import hashlib, os, re, shutil, subprocess, tempfile
from pathlib import Path


def sandbox_prefix(cfg):
    if cfg.get("sandbox_cmd") is not None:
        return list(cfg["sandbox_cmd"])  # p.ej. ["docker","run","--rm","--network=none",...]
    if shutil.which("unshare"):
        return ["unshare", "-rn"]  # sin red
    return None


def run_poc(poc_path, oracle, runs=2, timeout=120, cfg=None):
    """oracle: {"exit_code": int?, "stdout_contains": str?, "stdout_sha256": str?}.
    Debe haber al menos una condición de contenido (stdout_contains o sha256);
    un oráculo solo de exit_code se rechaza por débil."""
    cfg = cfg or {}
    if not (oracle.get("stdout_contains") or oracle.get("stdout_sha256")):
        return {"ok": False, "reason": "oráculo débil: requiere stdout_contains o stdout_sha256", "runs": []}
    prefix = sandbox_prefix(cfg)
    if prefix is None and not cfg.get("allow_unsandboxed"):
        return {"ok": False, "reason": "sin sandbox disponible (define sandbox_cmd)", "runs": []}
    results = []
    for i in range(runs):
        with tempfile.TemporaryDirectory(prefix="poc_") as d:  # directorio limpio por ejecución
            shutil.copy(poc_path, Path(d) / "poc.sh")
            try:
                r = subprocess.run((prefix or []) + ["bash", "poc.sh"], cwd=d, capture_output=True,
                                   timeout=timeout, text=True,
                                   env={"PATH": os.environ.get("PATH", ""), "HOME": d})
                out, rc = r.stdout, r.returncode
            except subprocess.TimeoutExpired:
                out, rc = "", 124
        ok = rc == oracle.get("exit_code", 0)
        if oracle.get("stdout_contains"):
            ok = ok and oracle["stdout_contains"] in out
        if oracle.get("stdout_sha256"):
            ok = ok and hashlib.sha256(out.encode()).hexdigest() == oracle["stdout_sha256"]
        results.append({"ok": ok, "rc": rc, "stdout_sha256": hashlib.sha256(out.encode()).hexdigest(),
                        "stdout_head": out[:500]})
    consistent = len({r["stdout_sha256"] for r in results}) == 1
    all_ok = all(r["ok"] for r in results)
    reason = "ok" if (all_ok and consistent) else ("inconsistente entre ejecuciones" if all_ok else "oráculo no cumplido")
    return {"ok": all_ok and consistent, "reason": reason, "runs": results,
            "poc_sha256": hashlib.sha256(Path(poc_path).read_bytes()).hexdigest()}


def _crashlike(kind, rc, err):
    if kind == "signal":  # C/C++: muerte por señal o sanitizer
        return rc < 0 or "AddressSanitizer" in err or "UndefinedBehaviorSanitizer" in err
    if kind == "java":  # Jazzer
        return rc != 0 and any(m in err for m in ("Java Exception", "FuzzerSecurityIssue", "deadly signal"))
    return False


def _signature(rc, err):
    """Firma estable del crash: código + primeras líneas con direcciones/números normalizados."""
    lines = [l for l in err.splitlines() if l.strip()][:5]
    norm = re.sub(r"0x[0-9a-fA-F]+|\d+", "N", "\n".join(lines))
    return hashlib.sha256(f"{rc}|{norm}".encode()).hexdigest()[:16]


def reproduce_crash(argv, kind, runs=2, timeout=120, cfg=None, env=None):
    """Reproduce un crash de fuzzing en sandbox sin red, `runs` veces. Solo prueba
    que el crash es REPRODUCIBLE y consistente; NO prueba explotabilidad ni impacto."""
    cfg = cfg or {}
    prefix = sandbox_prefix(cfg)
    if prefix is None and not cfg.get("allow_unsandboxed"):
        return {"ok": False, "reason": "sin sandbox disponible", "runs": []}
    results = []
    for _ in range(runs):
        try:
            r = subprocess.run((prefix or []) + argv, capture_output=True, timeout=timeout, text=True,
                               env=env or {"PATH": os.environ.get("PATH", "")})
            rc, err = r.returncode, r.stderr
        except subprocess.TimeoutExpired:
            rc, err = 124, ""
        results.append({"rc": rc, "crash": _crashlike(kind, rc, err), "sig": _signature(rc, err),
                        "stderr_head": err[:300]})
    ok = all(r["crash"] for r in results) and len({r["sig"] for r in results}) == 1
    reason = "ok" if ok else ("crash intermitente" if any(r["crash"] for r in results) else "no crashea")
    return {"ok": ok, "reason": reason, "kind": kind, "runs": results}
