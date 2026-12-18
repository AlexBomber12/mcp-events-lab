"""Run from repository root. Mutate only disposable sources, never a deployable artifact."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

suite = Path("tests/access.py").resolve()
original = Path("src/auth.rs").read_text()
mutants = {
    "signature": ("decode::<Claims>(&token, &key, &policy)",
                  "jsonwebtoken::dangerous::insecure_decode::<Claims>(&token)"),
    "issuer": ("claims.iss != self.issuer", "false"),
    "audience": ("policy.set_audience(&[&self.audience]);", "policy.validate_aud = false;"),
    "identity": ("claims.email != self.email", "false"),
}
with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copy(name, root)
    shutil.copytree("src", root/"src")
    # Unique package name prevents contaminating the normal test executable.
    manifest = root/"Cargo.toml"
    manifest.write_text(manifest.read_text().replace('name = "mcp-events-lab"', 'name = "access-mutant"')
        + '\n[[bin]]\nname="mcp-events-lab"\npath="src/main.rs"\n')
    lock = root/"Cargo.lock"
    lock.write_text(lock.read_text().replace('name = "mcp-events-lab"', 'name = "access-mutant"'))
    env = dict(os.environ, CARGO_TARGET_DIR=str(Path("target").resolve()))
    for label,(before,after) in mutants.items():
        assert original.count(before)==1
        (root/"src/auth.rs").write_text(original.replace(before,after))
        run=subprocess.run([sys.executable,str(suite)],cwd=root,env=env,capture_output=True,text=True,timeout=600)
        assert run.returncode and "MISSED "+label in run.stdout and "AssertionError" in run.stderr,run.stderr[-1200:]
        print("Detected",label,flush=True)
assert Path("src/auth.rs").read_text()==original
