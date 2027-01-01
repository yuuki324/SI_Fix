"""Run after scripts/build.py. Supply a local patched main and its matching server DEX."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("serial", help="Dedicated emulator, e.g. emulator-5554")
parser.add_argument("main", type=Path)
parser.add_argument("server", type=Path)
parser.add_argument("--build-tools", default="36.0.0")
parser.add_argument("--platform", default="android-35")
parser.add_argument("--root-registration", action="store_true",
                    help="Also exercise action 1 with emulator su in a local test process")
args = parser.parse_args()
if not re.fullmatch("emulator-[0-9]+", args.serial):
    parser.error("Use a disposable Android emulator")

here = Path(__file__).resolve().parent
build = here.parents[1] / "build"
sdk = Path(os.environ["ANDROID_HOME"])
android = sdk / "platforms" / args.platform / "android.jar"
d8 = sdk / "build-tools" / args.build_tools / "lib" / "d8.jar"
adb = [sdk / "platform-tools" / ("adb.exe" if os.name == "nt" else "adb"), "-s", args.serial]


def run(*cmd):
    subprocess.run(cmd, check=True)


with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    for name, target, dex in [("ArtSmoke", "compat_main", args.main),
                              ("StartupSmoke", "compat_server", args.server)]:
        classes = work / name
        classes.mkdir()
        sources = [here / (name + ".java")]
        if name == "StartupSmoke":
            sources.append(here / "e.java")
        run("javac", "-encoding", "UTF-8", "--release", "11", "-cp",
            os.pathsep.join(map(str, [android, build / target / "classes"])), "-d", classes, *sources)
        files = list(classes.rglob("*.class"))
        if name == "StartupSmoke":
            files.append(build / target / "classes/rikka/storageisolation/i0.class")
        run("java", "-cp", d8, "com.android.tools.r8.D8", "--min-api", "26",
            "--lib", android, "--output", classes, *files)
        remote = subprocess.check_output([*adb, "shell", "mktemp -d /data/local/tmp/siart.XXXXXXXX"],
                                         text=True).strip()
        if not re.fullmatch(r"/data/local/tmp/siart\.[a-zA-Z0-9]+", remote):
            raise RuntimeError("Unexpected test directory")
        try:
            run(*adb, "push", classes / "classes.dex", remote + "/test.dex")
            run(*adb, "push", dex, remote + "/target.dex")
            run(*adb, "shell", "cd " + remote + " && chmod 444 *.dex && "
                "CLASSPATH=test.dex:target.dex app_process /system/bin rikka.storageisolation." + name)
            if args.root_registration and name == "ArtSmoke":
                run(*adb, "shell", "cd " + remote + " && su 0 env CLASSPATH=test.dex:target.dex "
                    "app_process /system/bin rikka.storageisolation.ArtSmoke")
        finally:
            run(*adb, "shell", "cd " + remote + " && rm -f test.dex target.dex && rmdir " + remote)
