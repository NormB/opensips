"""vcon_assert.py <file.vcon> [expr ...]

Validate one written vCon against the core-05 schema and the strict member
list (the same rules as core/test/check_vcon.py), then evaluate each Python
expression with the parsed container bound to `v`.  Exit 1 on any failure.
"""
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# OpenSIPS keeps the checker with the core tests, Kamailio under test/check
CHECKER = next(p for p in (os.path.join(HERE, "..", "core", "test", "check_vcon.py"),
                           os.path.join(HERE, "check", "check_vcon.py"))
               if os.path.exists(p))
spec = importlib.util.spec_from_file_location("check_vcon", CHECKER)
cv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cv)

path = sys.argv[1]
ok = True
try:
    with open(path, encoding="utf-8") as f:
        v = json.load(f)
except Exception as e:  # noqa: BLE001
    print(f"{path}: not JSON: {e}")
    sys.exit(1)
errs = list(cv.VALIDATOR.iter_errors(v))
if errs:
    ok = False
    print("schema:", "; ".join(e.message[:120] for e in errs[:3]))
extra = cv.strict_members(v)
if extra:
    ok = False
    print("members core-05 does not define:", extra)
for expr in sys.argv[2:]:
    try:
        res = eval(expr, {"v": v})
    except Exception as e:  # noqa: BLE001
        res = False
        print(f"error in {expr}: {e!r}")
    if not res:
        ok = False
        print("false:", expr)
sys.exit(0 if ok else 1)
