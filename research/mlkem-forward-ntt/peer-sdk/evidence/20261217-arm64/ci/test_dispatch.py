from pathlib import Path
import itertools
import subprocess
import textwrap

source = Path(__file__).with_name("qualification.yml").read_text()
step = textwrap.dedent(source.split("  require-dispatch:\n",1)[1].split("run: |\n",1)[1])
for status in ("failure", "cancelled", "success", "skipped"):
    for outputs in itertools.product(("", "passed"), repeat=3):
        env = dict(zip("ABC", outputs), STATUS=status)
        rc = subprocess.run(["/bin/bash", "-e", "-c", step], env=env).returncode
        if (rc == 0) != (status == "success" and "passed" in outputs):
            raise ValueError((env, rc))
print("32/32 dispatch join states")
