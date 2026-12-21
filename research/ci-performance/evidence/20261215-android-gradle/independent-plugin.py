"""Local dependency cache relocation test using a separate, disposable Maven fixture."""
from http.server import SimpleHTTPRequestHandler,ThreadingHTTPServer
from functools import partial
from pathlib import Path
import os,subprocess,sys,threading,tempfile,hashlib,json,shutil
ci=Path('../../ci-max-round2').resolve()
sys.path.insert(0,str(ci/'src/artifact'))
import android_gradle_cache as seed
base=Path.cwd()
java=ci/'jdk21'
os.environ.update({'JAVA_HOME':str(java),'GITHUB_SHA':'a'*40,'GITHUB_RUN_ID':'1111','EXPECTED_AAR_SHA256':'b'*64,'EXPECTED_MANIFEST_SHA256':'c'*64})
gradle=ci/'gradle-9.7.1/bin/gradle'
assert hashlib.file_digest((ci/'gradle-9.7.1-bin.zip').open('rb'),'sha256').hexdigest()=='acd53f1edaf02f1a8ff99879f8a34b302661a057d9b063ae9e35b552f804d20a'
with tempfile.TemporaryDirectory(dir=base) as d:
    top=Path(d)
    repo=top/'repo'; coords=repo/'org/example/fixture/1.0'; coords.mkdir(parents=True)
    lib=top/'Fixture.java';lib.write_text('package org.example; public class Fixture {public static int v(){return 42;}}')
    subprocess.run([java/'bin/javac','-d',top/'classes',lib],check=True)
    subprocess.run([java/'bin/jar','--create','--file',coords/'fixture-1.0.jar','-C',top/'classes','.'],check=True)
    (coords/'fixture-1.0.pom').write_text('<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId><artifactId>fixture</artifactId><version>1.0</version></project>')
    plugin=top/'ProbePlugin.java'
    plugin.write_text('package org.example; import org.gradle.api.*; public class ProbePlugin implements Plugin<Project> { public void apply(Project p){ System.out.println("SYNTHETIC_PLUGIN_LOADED"); } }')
    subprocess.run([java/'bin/javac','-proc:none','-classpath',ci/'gradle-9.7.1/lib/*','-d',top/'plugins',plugin],check=True)
    prop=top/'plugins/META-INF/gradle-plugins/org.example.probe.properties'
    prop.parent.mkdir(parents=True);prop.write_text('implementation-class=org.example.ProbePlugin\n')
    plugin_dir=repo/'org/example/probe-plugin/1.0';plugin_dir.mkdir(parents=True)
    subprocess.run([java/'bin/jar','--create','--file',plugin_dir/'probe-plugin-1.0.jar','-C',top/'plugins','.'],check=True)
    (plugin_dir/'probe-plugin-1.0.pom').write_text('<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId><artifactId>probe-plugin</artifactId><version>1.0</version></project>')
    marker=repo/'org/example/probe/org.example.probe.gradle.plugin/1.0/org.example.probe.gradle.plugin-1.0.pom'
    marker.parent.mkdir(parents=True);marker.write_text('<project><modelVersion>4.0.0</modelVersion><groupId>org.example.probe</groupId><artifactId>org.example.probe.gradle.plugin</artifactId><version>1.0</version><packaging>pom</packaging><dependencies><dependency><groupId>org.example</groupId><artifactId>probe-plugin</artifactId><version>1.0</version></dependency></dependencies></project>')
    import zipfile
    sdk=top/'sdk.aar'
    with zipfile.ZipFile(sdk,'w') as z:
        z.write(coords/'fixture-1.0.jar','classes.jar')
        z.writestr('AndroidManifest.xml','<manifest package="dev.qperiapt.fixture" />')
    daemon=ThreadingHTTPServer(('127.0.0.1',0),partial(SimpleHTTPRequestHandler,directory=str(repo)))
    url='http://127.0.0.1:'+str(daemon.server_address[1])
    thread=threading.Thread(target=daemon.serve_forever,daemon=True);thread.start()
    def compile_java(name,offline=False):
        folder=top/name;project=folder/'project'
        source=project/'src/main/java/Main.java';source.parent.mkdir(parents=True)
        staging=folder/'local-repository/dev/qperiapt/sdk/0.2.1'
        staging.mkdir(parents=True)
        shutil.copyfile(sdk,staging/'sdk-0.2.1.aar')
        (staging/'sdk-0.2.1.pom').write_text('<project><modelVersion>4.0.0</modelVersion><groupId>dev.qperiapt</groupId><artifactId>sdk</artifactId><version>0.2.1</version><packaging>aar</packaging></project>')
        source.write_text('public class Main {public static void main(String[] a){System.out.println(org.example.Fixture.v());}}')
        (project/'settings.gradle').write_text("""
pluginManagement { repositories { maven { url = uri('"""+url+"""') } } }
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        exclusiveContent {
            forRepository { maven { url = file('../local-repository').toURI() } }
            filter { includeGroup('dev.qperiapt') }
        }
        maven { url = uri('"""+url+"""') }
    }
}
rootProject.name = 'relocation-check'
""")
        (project/'build.gradle').write_text("""
plugins { id 'java'; id 'org.example.probe' version '1.0' }
dependencies { implementation 'org.example:fixture:1.0'; runtimeOnly 'dev.qperiapt:sdk:0.2.1' }
tasks.register('resolveAar') {
    doLast {
        def files = configurations.runtimeClasspath.resolvedConfiguration.resolvedArtifacts
        assert files.size() == 2
        def owned = files.find { it.moduleVersion.id.group == "dev.qperiapt" }
        assert owned.extension == "aar"
        assert owned.file.canonicalPath == file("../local-repository/dev/qperiapt/sdk/0.2.1/sdk-0.2.1.aar").canonicalPath
        println("SELECTED_LOCAL_RELOCATED_AAR")
    }
}
""")
        args=[gradle,'--no-daemon','--warning-mode','fail','--no-build-cache','--no-configuration-cache','--project-dir',project]
        if offline: args+=['--offline']
        args+=['resolveAar','compileJava']
        execution=subprocess.run(args,cwd=project,env={**os.environ,'GRADLE_USER_HOME':str(folder/'home')},capture_output=True,text=True,timeout=120)
        print(name,execution.returncode,execution.stdout,execution.stderr,flush=True)
        execution.check_returncode()
        assert 'SYNTHETIC_PLUGIN_LOADED' in execution.stdout and 'SELECTED_LOCAL_RELOCATED_AAR' in execution.stdout
        output=project/'build/classes/java/main/Main.class';assert output.is_file()
        return hashlib.sha256(output.read_bytes()).hexdigest()
    online=compile_java('online')
    daemon.shutdown();daemon.server_close();thread.join()
    shutil.rmtree(repo)
    print('Local fixture repository shut down. Capturing the real module cache.',flush=True)
    seed_dir=top/'online/home/caches/modules-2'
    print('Modules:',[x.name for x in seed_dir.iterdir()]); print('Files:',[x.relative_to(seed_dir).as_posix() for x in seed_dir.rglob('*') if x.is_file()])
    seed.ROOT=top
    for rel in seed.INPUTS:
        path=top/rel;path.parent.mkdir(exist_ok=True,parents=True);shutil.copyfile(ci/'src'/rel,path)
    target=top/'target/modules'
    digest=seed.produce(seed_dir,target)
    incoming=top/'target/intake';incoming.mkdir()
    (target/seed.ARCHIVE).rename(incoming/seed.ARCHIVE)
    shutil.rmtree(top/'online')
    results={}
    for name in ('first-offline','second-offline'):
        seed.ROOT=top/name
        for rel in seed.INPUTS:
            path=seed.ROOT/rel;path.parent.mkdir(exist_ok=True,parents=True);shutil.copyfile(ci/'src'/rel,path)
        (seed.ROOT/'target').mkdir()
        seed.restore(top/name/'home/caches/modules-2',incoming,digest)
        results[name]=compile_java(name,True)
        assert results[name]==online
    packet=dict(scope='Synthetic plugin marker + plugin JAR + Java remote dependency + freshly staged exclusive local AAR, separate Gradle 9.7.1 process and clean directory per build, no Android SDK or product runtime',seed_sha256=digest,online_class_sha256=online,offline_class_sha256=results,repository_available_during_replay=False)
    print(json.dumps(packet,indent=2));(base/'plugin-relocation.json').write_text(json.dumps(packet,indent=2)+'\n')
