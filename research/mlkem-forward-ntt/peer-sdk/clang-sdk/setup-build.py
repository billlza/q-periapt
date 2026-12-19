"""Enable the SDK test in a separate measurement executable and park at block boundaries."""
from pathlib import Path
import sys
tt = Path(sys.argv[1]) / 'src/tests.rs'
body = tt.read_text()
first = '#[cfg(all(feature = "prepared-peer", qperiapt_performance_evidence))]\n#[test]\nfn prepared_peer_measurements() {'
if body.count(first) != 1: raise ValueError("SDK setup fixture changed")
i = body.index(first)
prefix, setup = body[:i], body[i:]
setup = setup.replace(first, '#[test]\nfn prepared_peer_measurements() {')
i = setup.index('        ("pq", 64, 0, 1),')
j = setup.index('    ] {', i)
setup = setup[:i]+''.join(f'        ("batch{n}", {n}, 0, 5),\n' for n in (1,4,8,12,16,24,32,64,128))+setup[j:]
line = "            let timed = |mode| {"
if setup.count(line) != 1: raise ValueError("setup timing boundary changed")
setup = setup.replace(line, '''            println!("READY,{seed},{label},{n},{block}");
            std::io::Write::flush(&mut std::io::stdout()).expect("announce");
            let mut ticket = String::new();
            std::io::stdin().read_line(&mut ticket).expect("setup controller");
            assert_eq!(ticket.trim(), format!("{seed},{label},{n},{block}"));
'''+line)
tt.write_text(prefix + setup)
lib=tt.with_name("lib.rs")
src=lib.read_text()
guard='#[cfg(all(test, qperiapt_performance_evidence))]'
if src.count(guard)!=1:raise ValueError('CompactRows visibility')
lib.write_text(src.replace(guard,'#[cfg(test)]'))
