"""Estado persistente por investigación (SQLite, WAL). Idempotente y reanudable."""
import hashlib, json, sqlite3, threading, time

SCHEMA = """
CREATE TABLE IF NOT EXISTS investigations(
  id TEXT PRIMARY KEY, target TEXT, sensitivity TEXT NOT NULL, created REAL);
CREATE TABLE IF NOT EXISTS runs(
  fingerprint TEXT PRIMARY KEY, inv TEXT, tool TEXT, args TEXT,
  out_path TEXT, rc INTEGER, ts REAL);
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY AUTOINCREMENT, inv TEXT, key TEXT, file TEXT, line INTEGER,
  rule TEXT, msg TEXT, tools TEXT, status TEXT DEFAULT 'nuevo', reason TEXT DEFAULT '',
  hypothesis TEXT DEFAULT '', UNIQUE(inv,key));
CREATE TABLE IF NOT EXISTS evidence(
  id INTEGER PRIMARY KEY AUTOINCREMENT, inv TEXT, finding_id INTEGER, ok INTEGER,
  detail TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS assets(
  inv TEXT, host TEXT, source TEXT, in_scope INTEGER, ts REAL, PRIMARY KEY(inv,host));
CREATE TABLE IF NOT EXISTS trace(
  id INTEGER PRIMARY KEY AUTOINCREMENT, inv TEXT, finding_id INTEGER, step INTEGER,
  tool TEXT, args TEXT, result TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS usage(
  id INTEGER PRIMARY KEY AUTOINCREMENT, inv TEXT, stage TEXT, model TEXT,
  prompt INTEGER, completion INTEGER, ts REAL);
"""
STATUSES = ("nuevo", "falso_positivo", "dudoso", "probable", "validado", "no_reproducido")


def fingerprint(tool, tool_version, ruleset_version, commit, args) -> str:
    """Huella de una ejecución. Incluye versiones de herramienta y reglas:
    si cambian, el resultado puede cambiar y SÍ debe repetirse."""
    blob = json.dumps([tool, tool_version, ruleset_version, commit, args], sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


class State:
    def __init__(self, path=":memory:"):
        self.db = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=30)
        self.db.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)

    def _x(self, sql, p=()):
        with self._lock:
            return self.db.execute(sql, p)

    def open_investigation(self, inv, target, sensitivity="confidential"):
        # INSERT OR IGNORE: reanudar NUNCA cambia la sensibilidad ya fijada.
        self._x("INSERT OR IGNORE INTO investigations VALUES(?,?,?,?)", (inv, target, sensitivity, time.time()))
        return self._x("SELECT * FROM investigations WHERE id=?", (inv,)).fetchone()

    # --- ejecuciones (caché por huella) ---
    def get_run(self, fp):
        return self._x("SELECT * FROM runs WHERE fingerprint=?", (fp,)).fetchone()

    def put_run(self, fp, inv, tool, args, out_path, rc):
        self._x("INSERT OR REPLACE INTO runs VALUES(?,?,?,?,?,?,?)",
                (fp, inv, tool, json.dumps(args, sort_keys=True), out_path, rc, time.time()))

    # --- hallazgos ---
    def upsert_finding(self, inv, f, tool):
        key = f"{f['file']}:{f['line']}:{f['rule']}"
        row = self._x("SELECT id,tools FROM findings WHERE inv=? AND key=?", (inv, key)).fetchone()
        if row:
            tools = set(row["tools"].split(","))
            tools.add(tool)
            self._x("UPDATE findings SET tools=? WHERE id=?", (",".join(sorted(tools)), row["id"]))
            return row["id"], False
        cur = self._x("INSERT INTO findings(inv,key,file,line,rule,msg,tools) VALUES(?,?,?,?,?,?,?)",
                      (inv, key, f["file"], f["line"], f["rule"], f.get("msg", "")[:300], tool))
        return cur.lastrowid, True

    def findings(self, inv, status=None):
        sql, p = "SELECT * FROM findings WHERE inv=?", [inv]
        if status:
            sql += " AND status=?"
            p.append(status)
        rows = self._x(sql, p).fetchall()
        # prioridad: aparece en más herramientas primero
        return sorted(rows, key=lambda r: -len(r["tools"].split(",")))

    def set_status(self, fid, status, reason="", hypothesis=None):
        assert status in STATUSES
        self._x("UPDATE findings SET status=?, reason=? WHERE id=?", (status, reason[:500], fid))
        if hypothesis is not None:
            self._x("UPDATE findings SET hypothesis=? WHERE id=?", (hypothesis, fid))

    def add_evidence(self, inv, fid, ok, detail):
        self._x("INSERT INTO evidence(inv,finding_id,ok,detail,ts) VALUES(?,?,?,?,?)",
                (inv, fid, int(ok), json.dumps(detail), time.time()))

    # --- activos descubiertos (recon) ---
    def add_asset(self, inv, host, source, in_scope):
        cur = self._x("INSERT OR IGNORE INTO assets VALUES(?,?,?,?,?)", (inv, host, source, int(in_scope), time.time()))
        return cur.rowcount == 1  # True si es nuevo

    def assets(self, inv, in_scope=None):
        sql, p = "SELECT host,source,in_scope FROM assets WHERE inv=?", [inv]
        if in_scope is not None:
            sql += " AND in_scope=?"
            p.append(int(in_scope))
        return [dict(r) for r in self._x(sql, p)]

    def add_trace(self, inv, fid, step, tool, args, result):
        self._x("INSERT INTO trace(inv,finding_id,step,tool,args,result,ts) VALUES(?,?,?,?,?,?,?)",
                (inv, fid, step, tool, json.dumps(args, sort_keys=True)[:500], result, time.time()))

    def trace(self, inv, fid=None):
        sql, p = "SELECT step,tool,args,result FROM trace WHERE inv=?", [inv]
        if fid:
            sql += " AND finding_id=?"; p.append(fid)
        return [dict(r) for r in self._x(sql + " ORDER BY id", p)]

    # --- tokens ---
    def add_usage(self, inv, stage, model, prompt, completion):
        self._x("INSERT INTO usage(inv,stage,model,prompt,completion,ts) VALUES(?,?,?,?,?,?)",
                (inv, stage, model, prompt, completion, time.time()))

    def usage_total(self, inv):
        r = self._x("SELECT COALESCE(SUM(prompt+completion),0) t FROM usage WHERE inv=?", (inv,)).fetchone()
        return r["t"]

    def usage_report(self, inv):
        return [dict(r) for r in self._x(
            "SELECT stage,model,SUM(prompt) prompt,SUM(completion) completion,COUNT(*) calls "
            "FROM usage WHERE inv=? GROUP BY stage,model", (inv,))]
