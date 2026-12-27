"""Build an isolated test package from the exact current SDK sources."""
from pathlib import Path
import shutil
import sys
here = Path(__file__).resolve().parent
root = here.parents[3]
src = root / "crates/q-periapt-sdk/src"
if sys.argv[1:] or not Path("repo").samefile(root):
    raise SystemExit("stage in the private provider workspace with its checkout link")
target = Path("fixture")
anchor="    impl PreparedPeer<'_> {\n"
s=(src/"lib.rs").read_text()
comparison=(here/"compare.rs.in").read_text()
# Identical digests can have different costs. Require the same SDK selector.
if (s.count("self.encapsulate_using::<_, _, DirectHash>(") != 1
        or comparison.count("rt.encapsulate_using::<_, _, crate::DirectHash>(") != 1):
    raise ValueError("Direct comparison must use the SDK hash selector")
if s.count(anchor)!=1:
    raise ValueError("SDK instrumentation anchor changed")
# Claim the fixture exactly once inside the caller's fresh private workspace.
target.mkdir(mode=0o700)
shutil.copytree(src, target / "src")
for name in ("Cargo.toml", "Cargo.lock"):
    shutil.copyfile(here / (name + ".in"), target / name)
(target/"src/lib.rs").write_text(s.replace(anchor,anchor+(here/"adapter.rs.in").read_text()))
(target/"src/tests.rs").write_text((src/"tests.rs").read_text()+
    '\nmod comparison {\nuse super::*;\n'+comparison+'\n}\n')
