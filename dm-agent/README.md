# DM Agent (esqueleto)

Orquestador de IA en la nube sobre tus herramientas existentes. Solo biblioteca estándar de Python 3.10+.
No instala ni reinstala nada: `config/tools.json` apunta a tus binarios.

## ⚠️ No lo subas a un repositorio público
Esta carpeta vive dentro de un repo de GitHub Pages: todo lo que se haga `push` allí se publica.
Cópiala a `/home/dm-security/security-tools/agent/` y no la comitees aquí.

## Flujo fijo
`sast → triage → hypothesize → validate` (el modelo decide solo *dentro* de cada etapa).
Cada etapa es idempotente y reanudable; el estado vive en SQLite (`var/state.db`).

```
export NVIDIA_API_KEY=...   # claves SOLO en variables de entorno
python -m dm_agent health                       # qué modelos existen hoy
python -m dm_agent run --inv acme-1 --target /ruta/repo --sensitivity public --sast semgrep --commit <sha>
python -m dm_agent status --inv acme-1          # hallazgos + tokens por etapa
python -m dm_agent.bench --data labeled.jsonl   # elegir modelos con TUS datos
python -m unittest discover -s tests            # 46 pruebas, sin red
```

## Defensas y dónde están
| Riesgo | Defensa | Archivo |
|---|---|---|
| Alcance / producción | Lista blanca (nombres, `*.dominio`, CIDR), host real por parser (anti `user@host`), filtro de hosts descubiertos, L3 = aprobación manual, argv sin shell, rechazo de args que empiezan por `-` | `policy.py`, `tools.py` |
| Barrera dura de red | nftables por usuario (**no probado en tu máquina**) | `scripts/egress_lock.sh` |
| Inyección desde el objetivo | Datos marcados `<untrusted_data>`; el modelo no tiene shell, solo tools con esquema; tool desconocida o inválida = rechazada; entorno del subproceso sin claves | `pipeline.py`, `llm.py`, `tools.py` |
| Falsa validación | `validado` solo lo da `validate.py`: PoC en directorio limpio, sin red, 2 ejecuciones, oráculo con contenido, resultado consistente | `validate.py` |
| Fuga de código | Sensibilidad por omisión `confidential` (solo proveedores `no_train`/`local`); no se puede bajar al reanudar; redactor siempre activo | `policy.py`, `state.py`, `redact.py` |
| Tool calling frágil | Validación de esquema, 2 intentos, cambio de proveedor, 429 con backoff | `llm.py` |
| Huella corta | Incluye versión de herramienta, versión de reglas, commit y args | `state.py`, `tools.py` |
| Resumen pierde detalle | Crudo en `var/runs/<huella>.out`; `ToolRegistry.get_raw()` para ampliar | `tools.py` |
| Costos descontrolados | `Budget` (pasos y tokens), tokens por etapa en SQLite, cascada flash → pro | `llm.py` |
| Calor de CPU | `nice -n 10`, timeout por herramienta | `tools.py` |

## Lo que NO está verificado
- Solo probado con herramientas falsas y modelo simulado (`tests/`). No hay llamadas reales a NVIDIA/Groq/Codex.
- `config/tools.json` y los IDs de modelo en `providers.json` son suposiciones: ajústalos y usa `health` y `bench`.
- `data_policy: "unknown"` bloquea esos proveedores para `private`/`confidential`; solo úsalos con `public`.
- El sandbox de PoC usa `unshare -rn` (sin red). Si tu kernel lo restringe el PoC fallará (seguro por omisión); configura `sandbox_cmd` con Docker `--network=none`.
- Etapa `hypothesize` solo propone; los PoC (`var/labs/<inv>/pocs/<id>.sh` + `<id>.oracle.json`) los escribes tú o Codex.
- Codex CLI como proveedor `cmd` es un adaptador simple (stdin→stdout), sin tool calling.
- Recon: `--stages recon --seeds dominio.lab` (subfinder pasivo → filtro → httpx). Todo host descubierto pasa por `Policy.filter_hosts`; lo descartado queda en la tabla `assets` con `in_scope=0`. katana va con `-fs fqdn`. Subfinder pasivo consulta fuentes de terceros: con `egress_lock.sh` hay que permitirlas o fallará.
- Fuzzing: `--stages fuzz --campaigns campanas.json` con `[{"tool":"afl_fuzz","args":{"target":"...","corpus":"...","out":"...","seconds":300}}]` (o `jazzer_fuzz`). Corre sin red, con `nice`, sin core dumps, tope de duración, rutas solo bajo `allowed_roots` (edita `policy.json`: por defecto `/home/dm-security/security-labs`). Cada crash se deduplica por contenido y se reproduce 2 veces; reproducible => `probable` ("impacto por determinar"), nunca `validado`. Supuestos sin probar con AFL++/Jazzer reales: AFL++ puede exigir `core_pattern` o no arrancar dentro de `unshare`; el objetivo recibe la entrada como fichero (`@@`); las firmas de crash para Jazzer se basan en texto de stderr.

## Prueba de extremo a extremo (laboratorio)
`python3 e2e/run_e2e.py /ruta/trabajo --fuzz-seconds 30` compila `e2e/lab_src/vuln.c` (desbordamiento de pila a propósito),
y corre `sast → triage → hypothesize → fuzz → validate` con **Semgrep y AFL++ reales** y un **modelo simulado**
(`e2e/mock_llm.py`, una regla trivial, NO es una IA) que ejercita la ruta HTTP real del enrutador. Comprueba además que repetir
todo no hace llamadas al modelo ni vuelve a ejecutar herramientas. Requiere `semgrep`, `afl-clang-fast`, `afl-fuzz` y `unshare`.
