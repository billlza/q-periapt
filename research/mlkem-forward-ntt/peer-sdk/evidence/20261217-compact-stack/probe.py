from pathlib import Path
import subprocess as sp
import tempfile, os
here = Path(__file__).resolve().parent
src = here/"foreign"
dst = here/"probes"
dst.mkdir(exist_ok=True)
c = (src/"client.c").read_text()
c = c[c.index("/* Only the retirement harness"):c.index('#include "consumer_entry.h"')]
(src.parent/"probes"/"probe.c").write_text("""#define _DARWIN_C_SOURCE 1
#define _GNU_SOURCE 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static _Noreturn void fail(const char *s) {fprintf(stderr,"%s",s);exit(2);}
static int run_consumer(int argc,char **argv){
 if(argv[argc]!=NULL)return 3;
 for(int i=1;i<argc;++i)puts(argv[i]);
 return 0;
}
"""+c+"""
int main(int argc, char **argv){return qpc_consumer_main(argc,argv);}
""")
sw=(src/"Client.swift").read_text()
sw=sw[sw.index("enum ProbeFailure:"):sw.index("func output(")]+"enum Probe {\n"+sw[sw.index("    private static func successorArguments"):sw.index("    static func run(_ arguments:")] + """
    static func probe() throws {
        for arg in try successorArguments(Array(CommandLine.arguments.dropFirst())) { print(arg) }
    }
}
do { try Probe.probe() } catch { exit(2) }
"""
(dst/"main.swift").write_text("import Foundation\n"+sw)
kt=(src/"ContinuityClient.kt").read_text()
(dst/"Probe.kt").write_text("import java.nio.file.Path\n"+kt[kt.index("private fun successorArguments"):kt.index("private fun run(arguments:")]+"""
fun main(args: Array<String>) {
    try { successorArguments(args.toList()).forEach { println(it) } }
    catch (_: IllegalArgumentException) { kotlin.system.exitProcess(2) }
}
""")
def jar(pkg,mod,v):
    return str(next((Path.home()/".gradle/caches/modules-2/files-2.1"/pkg/mod/v).glob("*/*.jar")))
stdlib=jar("org.jetbrains.kotlin","kotlin-stdlib","2.4.20")
jars=[stdlib,jar("org.jetbrains","annotations","13.0"),jar("org.jetbrains.kotlinx","kotlinx-coroutines-core-jvm","1.9.0")]+[jar("org.jetbrains.kotlin",a,"2.4.20") for a in ("kotlin-compiler-embeddable","kotlin-reflect","kotlin-script-runtime","kotlin-daemon-embeddable")]
sp.run(["clang","-std=c11","-Wall","-Wextra","-Werror","-Wpedantic",dst/"probe.c","-o",dst/"c"],check=True)
sp.run(["swiftc","-module-cache-path",dst/"module-cache","-warnings-as-errors",dst/"main.swift","-o",dst/"swift"],check=True)
sp.run(["java","-cp",os.pathsep.join(jars),"org.jetbrains.kotlin.cli.jvm.K2JVMCompiler","-Werror","-no-stdlib","-no-reflect","-classpath",stdlib,"-d",dst/"kt",dst/"Probe.kt"],check=True)
with tempfile.TemporaryDirectory(prefix="demo 路径 ",dir=dst) as td:
    root=Path(td).resolve()
    for lang,cmd in [("C",[dst/"c"]),("Swift",[dst/"swift"]),("Kotlin",["java","-cp",str(dst/"kt")+os.pathsep+stdlib,"ProbeKt"])]:
        count=0
        for base in ["owner", "é 空 格 --a", "parent (2)"]:
            work=root/base/"replacement"
            work.mkdir(parents=True,exist_ok=True,mode=0o700)
            addr="127.0.0.1:12345"
            start=["--retirement-successor",addr]
            for mode,end in [("bootstrap",[]),("message",["12"*32])]:
                expected=["--witness",addr,"--enrollment-parent",str(work),"2"]+(["--session",*end] if end else [])+["serve",str(work),mode]
                item=sp.run(cmd+start+[mode,*end],text=True,capture_output=True,cwd=work,timeout=12)
                assert item.returncode==0 and item.stdout.splitlines()==expected,(lang,item)
                count+=1
            for args,folder in [(start,work),(start+["bootstrap","extra"],work),(start+["message"],work),(start+["bad"],work),(start+["bootstrap"],work.parent)]:
                item=sp.run(cmd+args,text=True,capture_output=True,cwd=folder,timeout=12)
                assert item.returncode==2 and not item.stdout,(lang,item)
                count+=1
            item=sp.run(cmd+["self-check"],text=True,capture_output=True,cwd=root,timeout=12)
            assert item.returncode==0 and item.stdout.splitlines()==["self-check"]
            count+=1
        print(lang,count,"invocation checks passed")
