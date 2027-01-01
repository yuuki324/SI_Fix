#!/usr/bin/env python3
"""
Reproducible cross-platform builder for SI_Fix (GPL-3.0).
Works identically on GitHub Actions (ubuntu-latest) and local Windows/Linux/macOS.

Builds strictly from clean-room source code:
  1. Downloads pinned Google smali-dexlib2 / smali-util / Guava JARs (SHA-256 verified)
  2. Compiles compat-main -> compat_main.dex
  3. Compiles compat-server -> compat_server.dex
  4. Compiles patcher + dexlib2 via R8 shrinker -> patcher.dex
  5. Verifies every generated DEX with Android SDK dexdump -c
  6. Packages dist/SI_Fix-v29.0.1.zip (Unix LF enforced) + SHA-256 checksum
"""
import glob
import hashlib
import os
import shutil
import subprocess
import sys
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD_DIR = os.path.join(ROOT, "build")
CACHE_DIR = os.path.join(ROOT, ".cache", "maven")
DIST_DIR = os.path.join(ROOT, "dist")
OUT_ZIP = os.path.join(DIST_DIR, "SI_Fix-v29.0.1.zip")

MAVEN_DEPS = [
    (
        "smali-dexlib2-3.0.9.jar",
        "https://dl.google.com/dl/android/maven2/com/android/tools/smali/smali-dexlib2/3.0.9/smali-dexlib2-3.0.9.jar",
        "8b547506f62f91d74b70f4beb4989b99e1ff61fc50b2525e9796ca35f0a351dc",
    ),
    (
        "smali-util-3.0.9.jar",
        "https://dl.google.com/dl/android/maven2/com/android/tools/smali/smali-util/3.0.9/smali-util-3.0.9.jar",
        "4673762894ba4156081fc5c642f74d6e78aef8b1a9c7702d691e3171d8cc1153",
    ),
    (
        "guava-31.1-android.jar",
        "https://repo1.maven.org/maven2/com/google/guava/guava/31.1-android/guava-31.1-android.jar",
        "32ac2ed709d96d278b5d2e3e5cea178fa4939939c525fb647532f013308db309",
    ),
    (
        "failureaccess-1.0.1.jar",
        "https://repo1.maven.org/maven2/com/google/guava/failureaccess/1.0.1/failureaccess-1.0.1.jar",
        "a171ee4c734dd2da837e4b16be9df4661afab72a41adaf31eb84dfdaf936ca26",
    ),
]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def find_jdk() -> tuple[str, str]:
    exe = ".exe" if os.name == "nt" else ""
    candidates = []
    if os.environ.get("JAVA_HOME"):
        candidates.append(os.path.join(os.environ["JAVA_HOME"], "bin"))
    if shutil.which("javac"):
        candidates.append(os.path.dirname(shutil.which("javac")))
    if os.name == "nt":
        for pat in (r"C:\Users\*\.jdks\*\bin", r"C:\Program Files\Java\*\bin"):
            candidates.extend(sorted(glob.glob(pat), reverse=True))
    for b in candidates:
        java = os.path.join(b, "java" + exe)
        javac = os.path.join(b, "javac" + exe)
        if os.path.isfile(java) and os.path.isfile(javac):
            return java, javac
    raise RuntimeError("JDK (java & javac) not found; set JAVA_HOME")


def find_android_sdk() -> tuple[str, str, str]:
    exe = ".exe" if os.name == "nt" else ""
    sdk_roots = []
    for k in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        if os.environ.get(k):
            sdk_roots.append(os.environ[k])
    if os.name == "nt":
        sdk_roots.append(os.path.expandvars(r"%LOCALAPPDATA%\Android\Sdk"))
    else:
        sdk_roots.extend(["/usr/local/lib/android/sdk", os.path.expanduser("~/Android/Sdk")])

    sdk = next((p for p in sdk_roots if p and os.path.isdir(p)), None)
    if not sdk:
        raise RuntimeError("Android SDK not found; set ANDROID_HOME")

    # Pick highest installed android.jar >= 30
    plat_jars = sorted(glob.glob(os.path.join(sdk, "platforms", "android-*", "android.jar")), reverse=True)
    if not plat_jars:
        raise RuntimeError(f"No android.jar found in {sdk}/platforms")
    android_jar = plat_jars[0]

    # Pick highest build-tools with d8.jar & dexdump
    bt_dirs = sorted(glob.glob(os.path.join(sdk, "build-tools", "*")), reverse=True)
    d8_jar = None
    dexdump = None
    for bt in bt_dirs:
        c_d8 = os.path.join(bt, "lib", "d8.jar")
        c_dd = os.path.join(bt, "dexdump" + exe)
        if os.path.isfile(c_d8) and os.path.isfile(c_dd):
            d8_jar, dexdump = c_d8, c_dd
            break
    if not d8_jar or not dexdump:
        raise RuntimeError(f"No build-tools with lib/d8.jar and dexdump found in {sdk}/build-tools")
    return android_jar, d8_jar, dexdump


def ensure_deps() -> list[str]:
    os.makedirs(CACHE_DIR, exist_ok=True)
    jars = []
    for fn, url, expected_sha in MAVEN_DEPS:
        dst = os.path.join(CACHE_DIR, fn)
        if not os.path.isfile(dst) or sha256_file(dst) != expected_sha:
            print(f"Downloading {fn} ...")
            urllib.request.urlretrieve(url, dst)
            actual = sha256_file(dst)
            if actual != expected_sha:
                os.remove(dst)
                raise RuntimeError(f"SHA-256 mismatch for {fn}: {actual} != {expected_sha}")
        jars.append(dst)
    return jars


def run(cmd: list[str], cwd: str | None = None) -> None:
    print("+", " ".join(cmd))
    subprocess.run(cmd, check=True, cwd=cwd)


def verify_dex(dexdump: str, dex_path: str) -> None:
    res = subprocess.run(
        [dexdump, "-c", os.path.basename(dex_path)],
        cwd=os.path.dirname(dex_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    if "Checksum verified" not in res.stdout:
        raise RuntimeError(f"dexdump verification failed on {dex_path}:\n{res.stdout}\n{res.stderr}")
    print(f"  Verified {os.path.basename(dex_path)} ({os.path.getsize(dex_path)} bytes) via dexdump OK")


def build_compat_main(java: str, javac: str, android_jar: str, d8_jar: str, dexdump: str) -> str:
    work = os.path.join(BUILD_DIR, "compat_main")
    stubs_dir = os.path.join(work, "stubs", "rikka", "storageisolation")
    cls_dir = os.path.join(work, "classes")
    dex_dir = os.path.join(work, "dex")
    for d in (stubs_dir, cls_dir, dex_dir):
        os.makedirs(d, exist_ok=True)

    stubs = {
        "rikka/storageisolation/a1.java": (
            "package rikka.storageisolation; import android.os.IBinder; import java.util.Set; "
            "import java.util.concurrent.atomic.AtomicBoolean; "
            "public final class a1 { public static Set<Integer> a; public static AtomicBoolean b; public static IBinder c; }"
        ),
        "rikka/storageisolation/i0.java": (
            "package rikka.storageisolation; import android.os.IInterface; "
            "public interface i0 extends IInterface {}"
        ),
        "rikka/storageisolation/ModulePackageConfig.java": (
            "package rikka.storageisolation; import android.util.ArraySet; import java.util.ArrayList; "
            "public class ModulePackageConfig { public String a; public int b; public int c; public int d; "
            "public String e; public ArrayList f; public ArraySet g; public ArraySet h; }"
        ),
        "rikka/storageisolation/d1.java": (
            "package rikka.storageisolation; import java.util.Map; "
            "public final class d1 { public static i0 b; public static Map<String, ModulePackageConfig> a; "
            "public static ModulePackageConfig a(int uid) { return null; } }"
        ),
        "rikka/storageisolation/r0.java": "package rikka.storageisolation; public final class r0 { public static int a; }",
        "rikka/storageisolation/f0.java": "package rikka.storageisolation; public final class f0 { public static void b(String... s) {} }",
        "rikka/storageisolation/u0.java": "package rikka.storageisolation; import android.os.IBinder; public class u0 { public IBinder c(String s, IBinder b) { return b; } }",
        "rikka/storageisolation/m0.java": "package rikka.storageisolation; public final class m0 { public static m0 b; public String a; }",
        "rikka/storageisolation/f1.java": (
            "package rikka.storageisolation; import android.os.IInterface; "
            "public final class f1<T extends IInterface> { public final T a() { return null; } }"
        ),
        "rikka/storageisolation/w0.java": (
            "package rikka.storageisolation; import android.os.IInterface; "
            "public final class w0 { public static final f1<IInterface> a = null; }"
        ),
        "rikka/storageisolation/h.java": "package rikka.storageisolation; public interface h {}",
        "rikka/storageisolation/m.java": (
            "package rikka.storageisolation; import android.content.ContentValues; import android.net.Uri; import android.os.Bundle; "
            "public final class m { public String a; public Uri b; public ContentValues c; public Bundle d; }"
        ),
        "rikka/storageisolation/e.java": (
            "package rikka.storageisolation; import android.os.Binder; "
            "public class e extends Binder { public Binder a; }"
        ),
        "rikka/storageisolation/s.java": (
            "package rikka.storageisolation; import android.content.ContentProviderNative; "
            "public final class s extends e { public ContentProviderNative b; }"
        ),
        "rikka/storageisolation/r.java": (
            "package rikka.storageisolation; import android.content.ContentProviderNative; import android.content.IContentProvider; "
            "public final class r extends ContentProviderNative { public IContentProvider a; public h b; }"
        ),
        "rikka/storageisolation/q.java": (
            "package rikka.storageisolation; import android.content.ContentProviderNative; import android.content.IContentProvider; "
            "public final class q extends ContentProviderNative { public IContentProvider a; public h b; }"
        ),
        "rikka/storageisolation/o.java": (
            "package rikka.storageisolation; import android.content.ContentProviderNative; import android.content.IContentProvider; "
            "public final class o extends ContentProviderNative { public IContentProvider a; public h b; }"
        ),
        "rikka/storageisolation/q0.java": (
            "package rikka.storageisolation; import android.net.Uri; "
            "public final class q0 implements h { public static final q0 a = new q0(); public static String f(Uri u) { return null; } }"
        ),
        "rikka/storageisolation/v.java": (
            "package rikka.storageisolation; "
            "public final class v implements h { public static final v a = new v(); }"
        ),
        "rikka/storageisolation/h1.java": (
            "package rikka.storageisolation; import android.os.*; import java.io.FileDescriptor; "
            "public final class h1 { public static class a implements IBinder { public int a; "
            "public String getInterfaceDescriptor(){return \"\";} public boolean pingBinder(){return false;} "
            "public boolean isBinderAlive(){return false;} public IInterface queryLocalInterface(String s){return null;} "
            "public void dump(FileDescriptor f,String[] a){} public void dumpAsync(FileDescriptor f,String[] a){} "
            "public boolean transact(int c,Parcel d,Parcel r,int f){return true;} "
            "public void linkToDeath(DeathRecipient r,int f){} public boolean unlinkToDeath(DeathRecipient r,int f){return false;} } }"
        ),
        "android/os/ICancellationSignal.java": "package android.os; public interface ICancellationSignal {}",
        "android/content/IContentProvider.java": (
            "package android.content; import android.database.Cursor; import android.net.Uri; import android.os.Bundle; "
            "import android.os.ICancellationSignal; import android.os.RemoteException; "
            "public interface IContentProvider { "
            "Cursor query(AttributionSource a, Uri u, String[] p, Bundle b, ICancellationSignal s) throws RemoteException; "
            "Cursor query(String pkg, String tag, Uri u, String[] p, Bundle b, ICancellationSignal s) throws RemoteException; "
            "Cursor query(String pkg, Uri u, String[] p, Bundle b, ICancellationSignal s) throws RemoteException; }"
        ),
        "android/content/ContentProviderNative.java": "package android.content; import android.os.Binder; public abstract class ContentProviderNative extends Binder {}",
    }
    stubs_root = os.path.join(work, "stubs")
    srcs = []
    for rel, content in stubs.items():
        p = os.path.join(stubs_root, rel.replace("/", os.sep))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write(content + "\n")
        srcs.append(p)
    srcs.append(os.path.join(ROOT, "compat-main", "src", "rikka", "storageisolation", "CompatFix.java"))

    run([javac, "-encoding", "UTF-8", "--release", "11", "-cp", android_jar, "-d", cls_dir] + srcs)
    compat_classes = sorted(glob.glob(os.path.join(cls_dir, "rikka", "storageisolation", "CompatFix*.class")))
    run([java, "-cp", d8_jar, "com.android.tools.r8.D8", "--release", "--min-api", "21",
         "--lib", android_jar, "--output", dex_dir] + compat_classes)
    out_dex = os.path.join(dex_dir, "classes.dex")
    verify_dex(dexdump, out_dex)
    return out_dex


def build_compat_server(java: str, javac: str, android_jar: str, d8_jar: str, dexdump: str) -> str:
    work = os.path.join(BUILD_DIR, "compat_server")
    stubs_dir = os.path.join(work, "stubs", "rikka", "storageisolation")
    cls_dir = os.path.join(work, "classes")
    dex_dir = os.path.join(work, "dex")
    for d in (stubs_dir, cls_dir, dex_dir):
        os.makedirs(d, exist_ok=True)

    stubs = {
        "rikka/storageisolation/x2.java": (
            "package rikka.storageisolation;\n"
            "public final class x2 {\n"
            "    public static void \u6ca1\u6536\u732b\u62b1\u6795(String perm, String pkg, int uid) {}\n"
            "    public static void \u7830\u7830\u7830(int userId, int targetSdk, String perm, String pkg) {}\n"
            "    public static void \u597d\u997f\u5440(int userId, int targetSdk, String perm, String pkg) {}\n"
            "}\n"
        ),
        "rikka/storageisolation/h0.java": (
            "package rikka.storageisolation;\n"
            "import android.util.Pair;\n"
            "import java.util.List;\n"
            "import java.util.Set;\n"
            "public final class h0 {\n"
            "    public Set<Pair<String, String>> \u53ea\u662f\u8def\u8fc7\u7684\u9b54\u6cd5\u5c11\u5973;\n"
            "    public String \u540e\u65b9\u9c7c\u96f7\u63a5\u8fd1;\n"
            "    public Set<Pair<String, String>> \u55e1\u55e1\u55e1;\n"
            "    public int \u574f\u8036;\n"
            "    public String \u597d\u997f\u5440;\n"
            "    public List<String> \u8896\u5b50\u5c55\u5f00;\n"
            "}\n"
        ),
        "rikka/storageisolation/i0.java": (
            "package rikka.storageisolation;\n"
            "import java.util.Map;\n"
            "import java.util.Set;\n"
            "public final class i0 {\n"
            "    public static Set<Integer> \u6ca1\u6536\u732b\u62b1\u6795;\n"
            "    public static Map<Integer, h0> \u8868\u4ee5\u4e3a\u9171\u5c31\u8d62\u5566;\n"
            "}\n"
        ),
        "rikka/storageisolation/l0.java": (
            "package rikka.storageisolation;\n"
            "import java.util.List;\n"
            "import java.util.Set;\n"
            "public final class l0 {\n"
            "    public static int \u6ca1\u6536\u732b\u62b1\u6795(String a, int b, int c, String d, long e, String f, List g, Set h, Set i) { return 0; }\n"
            "}\n"
        ),
        "rikka/storageisolation/t.java": (
            "package rikka.storageisolation; public final class t {"
            "public static boolean \u8868\u4ee5\u4e3a\u9171\u5c31\u8d62\u5566() { return true; } }"
        ),
        "rikka/storageisolation/v2.java": (
            "package rikka.storageisolation;\n"
            "public final class v2 {\n"
            "    public static java.util.List<String> \u55e1\u55e1\u55e1(int uid, boolean refresh) { return null; }\n"
            "    public static int \u574f\u8036() { return -1; }\n"
            "    public static int \u7830\u7830\u7830() { return -1; }\n"
            "}\n"
        ),
        "rikka/storageisolation/server/e.java": (
            "package rikka.storageisolation.server;\n"
            "import java.util.concurrent.ExecutorService;\n"
            "public final class e extends android.os.Binder {\n"
            "    public boolean onTransact(int code, android.os.Parcel data, android.os.Parcel reply, int flags) { return false; }\n"
            "    public static ExecutorService \u7259\u818f\u56de\u6536;\n"
            "    public String \u6ca1\u6536\u732b\u62b1\u6795;\n"
            "    public boolean \u5192\u6ce1\u6ce1;\n"
            "    public boolean \u6ca1\u6709\u94b1\u94b1;\n"
            "    public int \u545c\u545c\u545c;\n"
            "}\n"
        ),
    }
    stubs_root = os.path.join(work, "stubs")
    srcs = []
    for rel, content in stubs.items():
        p = os.path.join(stubs_root, rel.replace("/", os.sep))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        srcs.append(p)
    srcs.append(os.path.join(ROOT, "compat-server", "src", "rikka", "storageisolation", "ServerCompatFix.java"))

    run([javac, "-encoding", "UTF-8", "--release", "11", "-cp", android_jar, "-d", cls_dir] + srcs)
    compat_classes = sorted(glob.glob(os.path.join(cls_dir, "rikka", "storageisolation", "ServerCompatFix*.class")))
    run([java, "-cp", d8_jar, "com.android.tools.r8.D8", "--release", "--min-api", "21",
         "--lib", android_jar, "--output", dex_dir] + compat_classes)
    out_dex = os.path.join(dex_dir, "classes.dex")
    verify_dex(dexdump, out_dex)
    return out_dex


def build_patcher(java: str, javac: str, android_jar: str, d8_jar: str, dexdump: str, dep_jars: list[str]) -> str:
    work = os.path.join(BUILD_DIR, "patcher")
    cls_dir = os.path.join(work, "classes")
    dex_dir = os.path.join(work, "dex")
    for d in (cls_dir, dex_dir):
        os.makedirs(d, exist_ok=True)

    srcs = sorted(glob.glob(os.path.join(ROOT, "patcher", "src", "si", "patcher", "*.java")))
    cp = os.pathsep.join(dep_jars)
    run([javac, "-encoding", "UTF-8", "--release", "11", "-cp", cp, "-d", cls_dir] + srcs)

    # Package patcher classes into a JAR for R8 shrinking alongside dexlib2
    patcher_jar = os.path.join(work, "patcher.jar")
    with zipfile.ZipFile(patcher_jar, "w") as zf:
        for root_d, _, files in os.walk(cls_dir):
            for fn in sorted(files):
                if fn.endswith(".class"):
                    full = os.path.join(root_d, fn)
                    zf.write(full, os.path.relpath(full, cls_dir).replace("\\", "/"))

    pg_conf = os.path.join(ROOT, "patcher", "proguard-rules.pro")
    run([
        java, "-cp", d8_jar, "com.android.tools.r8.R8",
        "--release", "--min-api", "26",
        "--lib", android_jar,
        "--pg-conf", pg_conf,
        "--output", dex_dir,
        patcher_jar,
    ] + dep_jars)

    dex_files = sorted(glob.glob(os.path.join(dex_dir, "classes*.dex")))
    if len(dex_files) != 1:
        raise RuntimeError(f"Expected single shrunk classes.dex, got: {dex_files}")
    verify_dex(dexdump, dex_files[0])
    return dex_files[0]


def package_zip(patcher_dex: str, compat_main_dex: str, compat_server_dex: str) -> None:
    stage = os.path.join(BUILD_DIR, "stage")
    if os.path.exists(stage):
        shutil.rmtree(stage)
    os.makedirs(stage, exist_ok=True)
    os.makedirs(DIST_DIR, exist_ok=True)

    # Copy module files enforcing Unix LF on text scripts/metadata
    mod_src = os.path.join(ROOT, "module")
    for root_d, _, files in os.walk(mod_src):
        for fn in sorted(files):
            src = os.path.join(root_d, fn)
            rel = os.path.relpath(src, mod_src)
            dst = os.path.join(stage, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            raw = open(src, "rb").read()
            if fn.endswith(".sh") or fn in ("module.prop", "update-binary", "updater-script"):
                raw = raw.replace(b"\r\n", b"\n")
            with open(dst, "wb") as f:
                f.write(raw)

    shutil.copy2(patcher_dex, os.path.join(stage, "patcher.dex"))
    shutil.copy2(compat_main_dex, os.path.join(stage, "compat_main.dex"))
    shutil.copy2(compat_server_dex, os.path.join(stage, "compat_server.dex"))

    if os.path.exists(OUT_ZIP):
        os.remove(OUT_ZIP)
    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for root_d, _, files in os.walk(stage):
            for fn in sorted(files):
                full = os.path.join(root_d, fn)
                arc = os.path.relpath(full, stage).replace("\\", "/")
                zf.write(full, arc)

    # Verify zero upstream binaries & Unix LF in packaged ZIP
    with zipfile.ZipFile(OUT_ZIP, "r") as zf:
        for name in zf.namelist():
            assert not name.endswith(".so"), f"Unexpected .so in ZIP: {name}"
            assert not name.endswith(".sdelta"), f"Unexpected .sdelta in ZIP: {name}"
            assert name != "main.dex", "Unexpected main.dex in ZIP"
            raw = zf.read(name)
            if name.endswith(".sh") or name == "module.prop" or name.endswith("update-binary"):
                assert b"\r\n" not in raw, f"CRLF detected in {name}"

    digest = sha256_file(OUT_ZIP)
    with open(OUT_ZIP + ".sha256", "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{digest}  {os.path.basename(OUT_ZIP)}\n")
    print(f"\n=== Built {OUT_ZIP} ({os.path.getsize(OUT_ZIP)} bytes, sha256={digest}) ===")


def main() -> None:
    if os.path.exists(BUILD_DIR):
        shutil.rmtree(BUILD_DIR)
    os.makedirs(BUILD_DIR, exist_ok=True)

    java, javac = find_jdk()
    android_jar, d8_jar, dexdump = find_android_sdk()
    print(f"JDK: {javac}")
    print(f"Android SDK: {android_jar}")
    dep_jars = ensure_deps()

    compat_main_dex = build_compat_main(java, javac, android_jar, d8_jar, dexdump)
    compat_server_dex = build_compat_server(java, javac, android_jar, d8_jar, dexdump)
    patcher_dex = build_patcher(java, javac, android_jar, d8_jar, dexdump, dep_jars)
    package_zip(patcher_dex, compat_main_dex, compat_server_dex)


if __name__ == "__main__":
    main()
