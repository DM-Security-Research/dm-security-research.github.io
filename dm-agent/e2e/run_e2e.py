"""Prueba de extremo a extremo con un objetivo de laboratorio.
uso: python3 e2e/run_e2e.py WORKDIR [--fuzz-seconds 30]
Usa herramientas REALES (semgrep, afl-clang-fast, afl-fuzz) y un modelo SIMULADO (mock_llm.py)."""
import argparse, json, os, shutil, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
from dm_agent.__main__ import main as cli  # noqa: E402
import mock_llm  # noqa: E402


def sh(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode:
        sys.exit(f"FALLÓ {cmd}\n{r.stderr[-800:]}")
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("work")
    ap.add_argument("--fuzz-seconds", type=int, default=30)
    a = ap.parse_args()
    work = Path(a.work).resolve()
    shutil.rmtree(work, ignore_errors=True)
    labs = work / "labs"
    src, build, corpus, out = labs / "src", labs / "build", labs / "corpus", labs / "out"
    for d in (src, build, corpus):
        d.mkdir(parents=True)
    for f in ("vuln.c", "SCOPE.md"):
        shutil.copy(HERE / "lab_src" / f, src / f)
    (corpus / "seed").write_bytes(b"\x04ABCD")

    print("== 1. compilar objetivo con AFL++ (+ stack protector)")
    sh(["afl-clang-fast", "-g", "-fstack-protector-all", str(src / "vuln.c"), "-o", str(build / "fuzz_target")],
       env={**os.environ, "AFL_QUIET": "1"})

    print("== 2. configuración del lab (copias de config/, sin tocar las originales)")
    conf = work / "conf"
    shutil.copytree(ROOT / "config", conf)
    srv = mock_llm.start()
    port = srv.server_address[1]
    prov = {"providers": [{"name": "mock", "type": "openai", "base_url": f"http://127.0.0.1:{port}/v1",
                           "model": "mock-triage", "roles": ["triage", "reason"], "data_policy": "local", "rpm": 0}]}
    (conf / "providers.json").write_text(json.dumps(prov))
    pol = {"allowed_hosts": [], "allowed_roots": [str(labs)], "max_auto_level": 2}
    (conf / "policy.json").write_text(json.dumps(pol))
    tools = json.loads((conf / "tools.json").read_text())
    sg = tools["tools"]["semgrep"]
    sg["argv"] = ["semgrep", "scan", "--sarif", "--quiet", "--metrics=off", "--disable-version-check",
                  "--config", str(HERE / "rules.yml"), "{path}"]
    (conf / "tools.json").write_text(json.dumps(tools))
    camp = work / "campaigns.json"
    camp.write_text(json.dumps([{"tool": "afl_fuzz", "args": {
        "target": str(build / "fuzz_target"), "corpus": str(corpus), "out": str(out), "seconds": a.fuzz_seconds}}]))

    env = {"DM_HOME": str(work / "home")}
    os.environ.update(env)
    base = ["run", "--inv", "lab-1", "--target", str(src), "--sensitivity", "public", "--conf", str(conf),
            "--home", str(work / "home"), "--commit", "lab", "--sast", "semgrep"]
    print("== 3. sast -> triage -> hypothesize"); cli(base + ["--stages", "sast,triage,hypothesize"])
    print(f"== 4. fuzz AFL++ {a.fuzz_seconds}s (sandbox sin red)")
    cli(base + ["--stages", "fuzz", "--campaigns", str(camp)])
    cli(["status", "--inv", "lab-1", "--home", str(work / "home")])

    print("== 5. PoC + oráculo para el crash reproducible, y validación independiente")
    from dm_agent.state import State
    st = State(str(work / "home" / "state.db"))
    crash = [f for f in st.findings("lab-1") if f["rule"] == "fuzz-crash" and f["status"] == "probable"]
    if not crash:
        print("!! AFL++ no encontró un crash reproducible en este tiempo"); return 1
    f = crash[0]
    pocs = work / "home" / "labs" / "lab-1" / "pocs"; pocs.mkdir(parents=True)
    (pocs / f"{f['id']}.sh").write_text(
        f'{build / "fuzz_target"} "{f["file"]}" 2>&1 >/dev/null | grep -o "stack smashing detected" | head -1\n')
    (pocs / f"{f['id']}.oracle.json").write_text(json.dumps({"stdout_contains": "stack smashing detected"}))
    cli(base + ["--stages", "validate"])
    cli(["status", "--inv", "lab-1", "--home", str(work / "home")])
    final = {r["id"]: r["status"] for r in st.findings("lab-1")}
    print("== 6. repetir todo: no debe gastar tokens ni volver a ejecutar herramientas")
    n_llm, n_runs = len(mock_llm.H.log), st._x("SELECT COUNT(*) c FROM runs").fetchone()["c"]
    cli(base + ["--stages", "sast,triage,hypothesize,fuzz,validate", "--campaigns", str(camp)])
    same = (len(mock_llm.H.log) == n_llm and st._x("SELECT COUNT(*) c FROM runs").fetchone()["c"] == n_runs)
    print("REPETICIÓN SIN COSTE:", same, "| llamadas al modelo:", n_llm)
    if not same:
        return 1
    print("RESULTADO:", final)
    return 0 if "validado" in final.values() else 1


if __name__ == "__main__":
    raise SystemExit(main())
