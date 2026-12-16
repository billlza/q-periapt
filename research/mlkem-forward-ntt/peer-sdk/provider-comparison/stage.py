"""Build an isolated test package from the exact current SDK sources."""
from pathlib import Path
import shutil
import sys
src = Path("crates/q-periapt-sdk/src")
here = Path(__file__).resolve().parent
target = Path(sys.argv[1])
shutil.copytree(src,target/"src")
for name in ("Cargo.toml","Cargo.lock"):
    shutil.copyfile(here / (name+".in"),target/name)
anchor="    impl PreparedPeer<'_> {\n"
s=(src/"lib.rs").read_text()
if s.count(anchor)!=1:
    raise ValueError("SDK instrumentation anchor changed")
(target/"src/lib.rs").write_text(s.replace(anchor,anchor+(here/"adapter.rs.in").read_text()))
(target/"src/tests.rs").write_text((src/"tests.rs").read_text()+
    '\nmod comparison {\nuse super::*;\n'+(here/"compare.rs.in").read_text()+'\n}\n')
