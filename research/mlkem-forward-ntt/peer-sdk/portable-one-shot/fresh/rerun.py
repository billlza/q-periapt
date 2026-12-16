"""Compare one-shot calls with a distinct, pre-generated public key per input."""
from pathlib import Path
import subprocess
import sys
import tempfile
import shutil
here = Path(__file__).resolve().parent
base = here.parent
with tempfile.TemporaryDirectory() as name:
    p = Path(name)
    for f in ("measure.py","public_matrix.h"):
        shutil.copyfile(base/f,p/f)
    text = (base/"driver.c").read_text()
    where="static uint64_t now(void)"
    add="""static uint8_t unique_keys[65*64][1184];
static void generate(void)
{
    uint8_t seed[64] = {0}, sk[2400];
    for (unsigned i=0;i<65*64;++i) {
        seed[0]=(uint8_t)(i&255u);
        seed[1]=(uint8_t)(i>>8);
        REQ(QPN_MLKEM_BRIDGE(768_keypair_derand)(unique_keys[i],sk,seed)==0);
    }
}
"""
    for a,b in [(where,add+where),('out+1088, ek[k],','out+1088, unique_keys[index*64+i],'),
                ('    REQ(argc==2','    generate();\n    REQ(argc==2')]:
        if text.count(a)!=1:
            raise ValueError(a)
        text=text.replace(a,b)
    (p/"driver.c").write_text(text)
    subprocess.run([sys.executable,"-ISB",str(p/"measure.py"),*sys.argv[1:]],check=True)
