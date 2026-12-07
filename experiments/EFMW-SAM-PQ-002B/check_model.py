"""Check the published SMT-LIB queries with the Z3 CLI or the system Z3 library."""
import ctypes
import ctypes.util
from pathlib import Path
import shutil
import subprocess

SOURCE = Path(__file__).with_name("obligations.smt2")
EXPECTED = ["unsat", "sat", "sat", "unsat", "unsat", "unsat", "unsat"]


def system_library():
    path = ctypes.util.find_library("z3")
    if path is None:
        raise SystemExit("Install z3 or its shared library to replay the SMT checks")
    lib = ctypes.CDLL(path)
    def function(name, restype, *args):
        fn = getattr(lib, name)
        fn.restype = restype
        fn.argtypes = args
        return fn

    ptr = ctypes.c_void_p
    config = function("Z3_mk_config", ptr)()
    context = function("Z3_mk_context", ptr, ptr)(config)
    try:
        version = function("Z3_get_full_version", ctypes.c_char_p)().decode()
        output = function("Z3_eval_smtlib2_string", ctypes.c_char_p, ptr,
                          ctypes.c_char_p)(context, SOURCE.read_bytes()).decode()
        return version, output
    finally:
        function("Z3_del_context", None, ptr)(context)
        function("Z3_del_config", None, ptr)(config)


def main():
    if shutil.which("z3"):
        version = subprocess.check_output(["z3", "-version"], text=True).strip()
        output = subprocess.check_output(["z3", str(SOURCE)], text=True)
    else:
        version, output = system_library()
    print(version)
    print(output, end="")
    answers = [line.strip() for line in output.splitlines() if line.strip() in {"sat", "unsat", "unknown"}]
    if answers != EXPECTED or "(error" in output:
        raise SystemExit("Unexpected solver result")


if __name__ == "__main__":
    main()
