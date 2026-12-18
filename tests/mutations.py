"""Mutate disposable receiver copies. A network failure alone does not count."""
import subprocess
import sys
import tempfile
from pathlib import Path

tests=Path(__file__).parent
original=(tests/"receiver.py").read_text()
for before,after in [
    ("return any(hmac.compare_digest(expected, s) for s in signature.split())","return True"),
    (".encode()+body,",'.encode()+body+b"x",')
]:
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)
        assert before in original
        (path/"receiver.py").write_text(original.replace(before,after))
        script=(tests/"e2e.py").read_text().replace("s=receiver()", """s=receiver()
def fail_handler(*args):
    import traceback
    traceback.print_exc()
s.handle_error=fail_handler""")
        (path/"e2e.py").write_text(script)
        run=subprocess.run([sys.executable,str(path/"e2e.py")],capture_output=True,text=True,timeout=90)
        assert run.returncode and "receiver.py" in run.stderr and "AssertionError" in run.stderr,run.stderr
        print("Detected",after)
assert original==(tests/"receiver.py").read_text()
