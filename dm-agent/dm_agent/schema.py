"""Validador mínimo de JSON Schema (type, required, properties, enum, items,
additionalProperties, maxLength, pattern, minimum, maximum)."""
import re
_T = {"string": str, "integer": int, "number": (int, float), "boolean": bool,
      "array": list, "object": dict}


def validate(value, schema, path="$"):
    """Devuelve lista de errores (vacía = válido)."""
    errs = []
    t = schema.get("type")
    if t:
        py = _T[t]
        ok = isinstance(value, py) and not (t in ("integer", "number") and isinstance(value, bool))
        if not ok:
            return [f"{path}: se esperaba {t}"]
    if "enum" in schema and value not in schema["enum"]:
        errs.append(f"{path}: valor fuera de enum")
    if t == "string" and "maxLength" in schema and len(value) > schema["maxLength"]:
        errs.append(f"{path}: demasiado largo")
    if t == "string" and "pattern" in schema and not re.fullmatch(schema["pattern"], value):
        errs.append(f"{path}: formato no permitido")
    if t in ("integer", "number"):
        if "minimum" in schema and value < schema["minimum"]:
            errs.append(f"{path}: menor que el mínimo")
        if "maximum" in schema and value > schema["maximum"]:
            errs.append(f"{path}: mayor que el máximo")
    if t == "object":
        props = schema.get("properties", {})
        for r in schema.get("required", []):
            if r not in value:
                errs.append(f"{path}.{r}: falta")
        if schema.get("additionalProperties") is False:
            for k in value:
                if k not in props:
                    errs.append(f"{path}.{k}: propiedad no permitida")
        for k, sub in props.items():
            if k in value:
                errs += validate(value[k], sub, f"{path}.{k}")
    if t == "array" and "items" in schema:
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errs.append(f"{path}: demasiados elementos")
        for i, v in enumerate(value):
            errs += validate(v, schema["items"], f"{path}[{i}]")
    return errs
