from pathlib import Path
from hashlib import sha256
import runpy,sys
d=Path(__file__).resolve().parent
root=Path(sys.argv[1])
def pinned(f,h):
    data=Path(f).read_bytes()
    if sha256(data).hexdigest()!=h: raise ValueError(f)
    return data.decode()
src=root/"crates/q-periapt-mlkem-native-sys/src"
peer=pinned(src/"prepared_peer.h","ff215a8f65da2daa611a51796a863a62dfa4fc9e8de4b54071eebd8a7c1bc9a1")
baseline=pinned(d/"control.h","643ad2033d812db9cc941e84d1653f5266d6fd68e7aff0edb32a336bbc2ef361")
h=runpy.run_path(str(d/"generate.py"))["header"](4)
ntt=(d/"transform.h").read_text().split("static inline void qpt_inv_layer")[0]
body=peer[peer.index("static int qpn_peer_encrypt("):peer.index("int QPN_MLKEM_BRIDGE(768_apply_peer)",peer.index("static int qpn_peer_encrypt("))]
old="    mlk_polyvec_ntt(&w.r);\n    mlk_polyvec_mulcache_compute(&w.cache, &w.r);"
if body.count(old)!=1: raise ValueError("forward anchor")
body=body.replace(old,"    qpt_forward(&w.r, &w.cache);").replace("qpn_peer_encrypt","qpt_encrypt")
tail=baseline[baseline.index("static int qpn_portable_one_shot"):]
out=baseline[:baseline.index("static void qpn_public_matrix")]+h+"\n"+ntt+body+tail.replace("qpn_peer_encrypt","qpt_encrypt").replace("qpn_public_matrix","qpm4_matrix")
(d/"candidate.h").write_text(out)
print(sha256(out.encode()).hexdigest())
