# DM Agent (esqueleto)

Orquestador de IA en la nube sobre tus herramientas existentes. Solo biblioteca estándar de Python 3.10+.
No instala ni reinstala nada: `config/tools.json` apunta a tus binarios.

## ⚠️ No lo subas a un repositorio público
Esta carpeta vive dentro de un repo de GitHub Pages: todo lo que se haga `push` allí se publica.
Cópiala a `/home/dm-security/security-tools/agent/` y no la comitees aquí.

## Flujo
`sast → triage → hypothesize → validate` más etapas opcionales `recon`, `fuzz` e **`investigate`**. En las etapas fijas el modelo decide solo *dentro* de cada una; en `investigate` hay un **ciclo autónomo y acotado de tool calling** (ver abajo).
Cada etapa es idempotente y reanudable; el estado vive en SQLite (`var/state.db`).

```
export NVIDIA_API_KEY=...   # claves SOLO en variables de entorno
python -m dm_agent health                       # qué modelos existen hoy
python -m dm_agent run --inv acme-1 --target /ruta/repo --sensitivity public --sast semgrep --commit <sha>
python -m dm_agent status --inv acme-1          # hallazgos + tokens por etapa
python -m dm_agent.bench --data labeled.jsonl   # elegir modelos con TUS datos
python -m unittest discover -s tests            # 64 pruebas, sin red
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


## Herramientas configuradas (`config/tools.json`)
| Herramienta | Nivel | Estado |
|---|---|---|
| `semgrep`, `codeql_results` | L0 | semgrep probado real; codeql solo lee un SARIF ya generado |
| `slither_scan`, `spotbugs_scan` (+Find Security Bugs) | L0 | **probadas con binarios reales** (fixtures en `tests/fixtures/`) |
| `joern_scan` | L0 | **SIN PROBAR** (no hay Joern aquí): el formato de `joern-scan` es una suposición |
| `afl_fuzz`, `jazzer_fuzz` | L1 sandbox | AFL++ probado real; Jazzer sin probar |
| `echidna_fuzz`, `medusa_fuzz` | L1 sandbox | **probadas con binarios reales** (Echidna 2.2.6, Medusa 1.3.1) |
| `httpx_probe`, `nuclei_scan`, `subfinder_passive`, `katana_crawl`, `naabu_ports` | L2 | solo con herramientas falsas |
No hay herramienta para Forge/Cast/Anvil, ZAP, Burp, Caido ni mitmproxy todavía.

## Ciclo autónomo (`--stages investigate`)
Sobre cada hallazgo `dudoso` el modelo elige herramientas (solo las de **nivel 0** por omisión; amplía con `--investigate-tools`),
ve resultados compactos y cierra con `conclude`. Límites en código: 8 pasos, 3 bloqueos de política (señal de inyección → aborta),
máx. 2 llamadas por turno, llamadas repetidas no se re-ejecutan, resultados antiguos se compactan, traza en la tabla `trace`.
Herramientas pseudo: `read_code` (solo dentro del objetivo), `get_raw`, `conclude`. Los resultados vuelven como
`<untrusted_data>` en mensajes de usuario (protocolo independiente del proveedor; sin `tool_call_id`).
**Limitaciones:** solo opera sobre hallazgos ya existentes (no abre investigaciones nuevas por su cuenta); los fuzzers Web3
dejan `probable` con el contraejemplo, nunca `validado` (falta PoC con Foundry); un fuzzer aleatorio puede no encontrar nada en una
pasada (Echidna falló en una ejecución y acertó en otra con el mismo lab) y repetir con los mismos argumentos devuelve la caché:
cambia `limit`/`seconds` para volver a intentarlo. El modelo de las pruebas es un simulador, no una IA: la calidad real del tool calling hay
que medirla con `dm_agent.bench` y un modelo de verdad.

E2E #2 (Solidity + Java, herramientas reales): `python3 e2e/run_e2e_web3_java.py WORK --fsb /ruta/findsecbugs-plugin.jar`.

## Investigación de programas (`research/`)
Datos PÚBLICOS, pocas peticiones, sin autenticación: `research/yeswehack_programs.py OUT` (API pública de YesWeHack: reportes totales y de los últimos 7 días,
recompensas, tipos de alcance) y `research/immunefi_programs.py OUT` (listado público: recompensa máxima, lenguajes, fecha de lanzamiento, KYC, PoC requerido).
Limitaciones: ninguna de las dos fuentes publica tiempo hasta el pago ni porcentaje de reportes pagados; `average_first_response_time` de YesWeHack vale 1 en 47 de 50 programas (sin unidad confirmada).
