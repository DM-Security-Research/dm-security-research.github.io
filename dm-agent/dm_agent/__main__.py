import argparse, json, os, sys
from pathlib import Path

from .llm import Budget, Router
from .pipeline import Pipeline
from .policy import Policy
from .state import State
from .tools import ToolRegistry

ROOT = Path(__file__).resolve().parent.parent


def _load(p):
    return json.loads(Path(p).read_text())


def _approver(prompt):
    if not sys.stdin.isatty():
        return False
    return input(prompt + " [s/N] ").strip().lower() == "s"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="dm_agent")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--inv", required=True)
    r.add_argument("--target", required=True, help="directorio del código")
    r.add_argument("--sensitivity", choices=["public", "private", "confidential"], default="confidential")
    r.add_argument("--stages", default="sast,triage,hypothesize,validate")
    r.add_argument("--commit", default="unknown")
    r.add_argument("--campaigns", default="", help="JSON con [{\"tool\",\"args\"}] para la etapa fuzz")
    r.add_argument("--investigate-tools", default="", help="herramientas que el ciclo autónomo puede llamar (por omisión: todas las de nivel 0)")
    r.add_argument("--sast-args", default="", help='JSON {"herramienta": {args}} que sustituye los args SAST por omisión')
    r.add_argument("--seeds", default="", help="dominios semilla para la etapa recon, separados por coma")
    r.add_argument("--sast", default="semgrep", help="herramientas SAST separadas por coma")
    r.add_argument("--max-tokens", type=int, default=200_000)
    r.add_argument("--conf", default=str(ROOT / "config"))
    r.add_argument("--home", default=os.environ.get("DM_HOME", str(ROOT / "var")))
    h = sub.add_parser("health")
    h.add_argument("--conf", default=str(ROOT / "config"))
    s = sub.add_parser("status")
    s.add_argument("--inv", required=True)
    s.add_argument("--home", default=os.environ.get("DM_HOME", str(ROOT / "var")))
    a = ap.parse_args(argv)

    if a.cmd == "health":
        for p in Router.from_config(_load(f"{a.conf}/providers.json"), budget=Budget()).providers:
            print(f"{p.name:20} {p.model:35} {'OK' if p.health() else 'NO DISPONIBLE'}")
        return 0
    home = Path(a.home)
    home.mkdir(parents=True, exist_ok=True)
    state = State(str(home / "state.db"))
    if a.cmd == "status":
        for f in state.findings(a.inv):
            print(f"#{f['id']:<4} {f['status']:15} {f['file']}:{f['line']} {f['rule']} [{f['tools']}]")
        print(json.dumps(state.usage_report(a.inv), indent=1))
        return 0
    inv = state.open_investigation(a.inv, a.target, a.sensitivity)
    policy = Policy(_load(f"{a.conf}/policy.json"), approver=_approver)
    budget = Budget(max_tokens=a.max_tokens)
    router = Router.from_config(_load(f"{a.conf}/providers.json"), state=state, budget=budget)
    for p in router.providers:  # salta modelos que ya no existen
        p.health()
    reg = ToolRegistry(_load(f"{a.conf}/tools.json"), policy, state, home / "runs", a.commit)
    scope = (Path(a.target) / "SCOPE.md")
    explicit_sast = json.loads(a.sast_args) if a.sast_args else {}
    sast_tools = a.sast.split(",")
    sast_args = {}
    for tname in sast_tools:  # por defecto: la herramienta SAST escanea el directorio del objetivo
        props = reg.tools.get(tname, {}).get("schema", {}).get("properties", {})
        if "path" in props:
            sast_args[tname] = {"path": a.target}
    sast_args.update(explicit_sast)
    pipe = Pipeline(a.inv, a.target, state, reg, router, inv["sensitivity"],  # sensibilidad guardada manda
                    scope.read_text() if scope.exists() else "", sast_tools, sast_args=sast_args,
                    labs_dir=home / "labs" / a.inv, seeds=[x for x in a.seeds.split(",") if x],
                    campaigns=_load(a.campaigns) if a.campaigns else [],
                    investigate_tools=[x for x in a.investigate_tools.split(",") if x] or None)
    print(pipe.run(a.stages.split(",")))
    print(json.dumps(state.usage_report(a.inv), indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
