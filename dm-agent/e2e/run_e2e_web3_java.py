"""E2E #2: Solidity + Java con herramientas REALES (slither, spotbugs+FSB, echidna, medusa) y modelo SIMULADO
que ejerce el ciclo autónomo de tool calling por HTTP.
uso: python3 e2e/run_e2e_web3_java.py WORKDIR --fsb /ruta/findsecbugs-plugin.jar   (PATH debe tener slither, spotbugs, echidna, medusa, solc, javac)"""
import argparse, json, os, shutil, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from dm_agent.__main__ import main as cli  # noqa: E402
from dm_agent.state import State  # noqa: E402
import mock_llm  # noqa: E402


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("work"); ap.add_argument("--fsb", required=True)
    ap.add_argument("--echidna-limit", type=int, default=50000); ap.add_argument("--medusa-seconds", type=int, default=20)
    a = ap.parse_args()
    missing = [t for t in ("slither", "spotbugs", "echidna", "medusa", "solc", "javac") if not shutil.which(t)]
    if missing:
        sys.exit(f"faltan herramientas en PATH: {missing}")
    work = Path(a.work).resolve(); shutil.rmtree(work, ignore_errors=True)
    labs = work / "labs"; shutil.copytree(HERE / "lab_web3_java", labs)
    (labs / "SCOPE.md").write_text("# SCOPE (lab)\n- Contratos y clases de laboratorio locales. Sin red.\n- No califican: patrones sin impacto (p.ej. llamadas de bajo nivel con retorno comprobado).\n")
    classes = labs / "java" / "classes"; classes.mkdir()
    subprocess.run(["javac", "-g", "-d", str(classes), str(labs / "java/src/Vuln.java")], check=True, capture_output=True)
    sol = labs / "sol"
    os.environ["LAB_SOL"] = str(sol)
    conf = work / "conf"; shutil.copytree(HERE.parent / "config", conf)
    srv = mock_llm.start()
    (conf / "providers.json").write_text(json.dumps({"providers": [{
        "name": "mock", "type": "openai", "base_url": f"http://127.0.0.1:{srv.server_address[1]}/v1", "model": "mock-triage",
        "roles": ["triage", "reason"], "data_policy": "local", "rpm": 0}]}))
    (conf / "policy.json").write_text(json.dumps({"allowed_hosts": [], "allowed_roots": [str(labs)], "max_auto_level": 2}))
    tools = json.loads((conf / "tools.json").read_text())
    tools["tools"]["spotbugs_scan"]["consts"]["fsb"] = a.fsb
    (conf / "tools.json").write_text(json.dumps(tools))
    camp = work / "campaigns.json"
    camp.write_text(json.dumps([
        {"tool": "echidna_fuzz", "args": {"path": str(sol / "Vault.sol"), "contract": "VaultTest", "limit": a.echidna_limit}},
        {"tool": "medusa_fuzz", "args": {"config": str(sol / "medusa.json"), "seconds": a.medusa_seconds}}]))
    sast_args = json.dumps({"slither_scan": {"path": str(sol)}, "spotbugs_scan": {"classes": str(classes)}})
    home = work / "home"
    base = ["run", "--inv", "lab-2", "--target", str(labs), "--sensitivity", "public", "--conf", str(conf), "--home", str(home),
            "--commit", "lab", "--sast", "slither_scan,spotbugs_scan", "--sast-args", sast_args]
    print("== 1. sast (slither + spotbugs/FSB) + triage"); print(cli(base + ["--stages", "sast,triage"]))
    print("== 2. ciclo AUTÓNOMO de tool calling sobre los 'dudoso'"); print(cli(base + ["--stages", "investigate"]))
    print("== 3. fuzzing Web3 (echidna + medusa, sandbox sin red)"); print(cli(base + ["--stages", "fuzz", "--campaigns", str(camp)]))
    st = State(str(home / "state.db"))
    print("== estado final")
    for f in st.findings("lab-2"):
        print(f"  #{f['id']:<3}{f['status']:15} {f['rule'][:48]:48} {Path(f['file']).name}:{f['line']}")
    print("== traza del ciclo autónomo")
    for t in st.trace("lab-2"):
        print(f"  paso {t['step']} {t['tool']:12} {t['args'][:70]} -> {t['result'].splitlines()[0][:70]}")
    n_llm, n_runs = len(mock_llm.H.log), st._x("SELECT COUNT(*) c FROM runs").fetchone()["c"]
    print("== 4. repetir todo: sin coste"); cli(base + ["--stages", "sast,triage,investigate,fuzz", "--campaigns", str(camp)])
    same = len(mock_llm.H.log) == n_llm and st._x("SELECT COUNT(*) c FROM runs").fetchone()["c"] == n_runs
    print("REPETICIÓN SIN COSTE:", same)
    fz = [f for f in st.findings("lab-2") if f["rule"].startswith(("echidna:", "medusa:"))]
    return 0 if same and fz and all(f["status"] == "probable" for f in fz) else 1


if __name__ == "__main__":
    raise SystemExit(main())
