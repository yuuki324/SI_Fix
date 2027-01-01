/*
 * SI_Fix - Compatibility & Reliability Fix for Storage Isolation v29.0.1
 * Copyright (C) 2026 SI_Fix Contributors
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */
package si.patcher;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.builder.BuilderInstruction;
import com.android.tools.smali.dexlib2.builder.BuilderOffsetInstruction;
import com.android.tools.smali.dexlib2.builder.BuilderTryBlock;
import com.android.tools.smali.dexlib2.builder.Label;
import com.android.tools.smali.dexlib2.builder.MethodLocation;
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10t;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction20t;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21t;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22c;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22t;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction30t;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.DexFile;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.TryBlock;
import com.android.tools.smali.dexlib2.iface.ExceptionHandler;
import com.android.tools.smali.dexlib2.iface.debug.DebugItem;
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.Reference;
import com.android.tools.smali.dexlib2.iface.reference.StringReference;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference;
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;
import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Clean-room on-device DEX bytecode patcher built on Google's smali-dexlib2.
 * Merges our clean-room CompatFix / ServerCompatFix classes and applies surgical
 * instruction edits directly to the user's installed DEX files.
 */
final class DexPatcher {
    private static final Opcodes DEX_OPCODES = Opcodes.forApi(21);
    private static final String MAIN_DEX_ORIG_SHA256 =
            "a407674bba778267bac3d50bbdf528fa72fc219f46ef0463ad91bc58a56e82b9";
    private static final String SERVER_DEX_ORIG_SHA256 =
            "c410e8924da1a08f8fe05d8e5d36cae5eb1cb6a192bca219f9b940471db08d7a";

    private static final String T_COMPAT = "Lrikka/storageisolation/CompatFix;";
    private static final String T_SERVER_COMPAT = "Lrikka/storageisolation/ServerCompatFix;";

    private DexPatcher() {
    }

    static boolean hasClass(byte[] dexBytes, String typeDesc) {
        try {
            DexBackedDexFile dex = new DexBackedDexFile(DEX_OPCODES, dexBytes);
            for (ClassDef cd : dex.getClasses()) {
                if (typeDesc.equals(cd.getType())) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    static boolean hasMethod(byte[] dexBytes, String typeDesc, String methodName) {
        try {
            DexBackedDexFile dex = new DexBackedDexFile(DEX_OPCODES, dexBytes);
            for (ClassDef cd : dex.getClasses()) {
                if (typeDesc.equals(cd.getType())) {
                    for (Method m : cd.getMethods()) {
                        if (methodName.equals(m.getName())) {
                            return true;
                        }
                    }
                    return false;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    static int patchMainDex(File origFile, File compatDexFile, File outFile) throws Exception {
        byte[] origBytes = Main.readAllBytes(origFile);
        if (hasClass(origBytes, T_COMPAT)) {
            return hasMethod(origBytes, T_COMPAT, "isPidDefinitelyDead") ? 10 : 11;
        }
        String sha = BinaryPatcher.sha256Hex(origBytes);
        if (!MAIN_DEX_ORIG_SHA256.equals(sha)) {
            System.err.println("SHA-256 mismatch for main.dex: actual=" + sha + ", expected=" + MAIN_DEX_ORIG_SHA256);
            return 2;
        }

        DexBackedDexFile origDex = new DexBackedDexFile(DEX_OPCODES, origBytes);
        DexBackedDexFile compatDex = new DexBackedDexFile(DEX_OPCODES, Main.readAllBytes(compatDexFile));

        int[] hitCounts = new int[12];
        List<ClassDef> outClasses = new ArrayList<>();
        for (ClassDef cd : origDex.getClasses()) {
            String t = cd.getType();
            if ("Lrikka/storageisolation/SystemProcess;".equals(t)) {
                outClasses.add(patchSystemProcess(cd));
                hitCounts[0]++;
            } else if ("Lrikka/storageisolation/u0;".equals(t)) {
                outClasses.add(patchU0(cd));
                hitCounts[1]++;
            } else if ("Lrikka/storageisolation/m1;".equals(t)) {
                outClasses.add(patchM1(cd));
                hitCounts[2]++;
            } else if ("Lrikka/storageisolation/a1;".equals(t)) {
                outClasses.add(patchA1(cd));
                hitCounts[3]++;
            } else if ("Lrikka/storageisolation/q0;".equals(t)) {
                outClasses.add(patchQ0(cd));
                hitCounts[4]++;
            } else if ("Lrikka/storageisolation/q0$a;".equals(t)) {
                outClasses.add(patchCursorWrapperGetString(cd, false));
                hitCounts[5]++;
            } else if ("Lrikka/storageisolation/v$a;".equals(t)) {
                outClasses.add(patchCursorWrapperGetString(cd, true));
                hitCounts[6]++;
            } else if ("Lrikka/storageisolation/c1;".equals(t)) {
                outClasses.add(patchC1(cd));
                hitCounts[7]++;
            } else if ("Lrikka/storageisolation/s;".equals(t)) {
                outClasses.add(patchS(cd));
                hitCounts[8]++;
            } else if ("Lrikka/storageisolation/v;".equals(t)) {
                outClasses.add(patchV(cd));
                hitCounts[9]++;
            } else if ("Lrikka/storageisolation/d1$a;".equals(t)) {
                outClasses.add(patchClient(cd, true));
                hitCounts[10]++;
            } else if ("Lrikka/storageisolation/j0;".equals(t)) {
                outClasses.add(patchClient(cd, false));
                hitCounts[11]++;
            } else {
                outClasses.add(cd);
            }
        }
        for (int i = 0; i < hitCounts.length; i++) {
            if (hitCounts[i] != 1) {
                throw new IOException("main.dex patch target #" + i + " hit count=" + hitCounts[i]);
            }
        }
        outClasses.addAll(compatDex.getClasses());

        byte[] outBytes = writeDexToBytes(outClasses);
        Main.writeAllBytes(outFile, outBytes);
        return 0;
    }

    static byte[] patchServerDex(byte[] origBytes, File compatServerDexFile) throws Exception {
        String sha = BinaryPatcher.sha256Hex(origBytes);
        if (!SERVER_DEX_ORIG_SHA256.equals(sha)) {
            System.err.println("SHA-256 mismatch for server-v355.dex: actual=" + sha + ", expected=" + SERVER_DEX_ORIG_SHA256);
            return null;
        }

        DexBackedDexFile origDex = new DexBackedDexFile(DEX_OPCODES, origBytes);
        DexBackedDexFile compatDex = new DexBackedDexFile(DEX_OPCODES, Main.readAllBytes(compatServerDexFile));

        int[] hitCounts = new int[4];
        List<ClassDef> outClasses = new ArrayList<>();
        for (ClassDef cd : origDex.getClasses()) {
            String t = cd.getType();
            ClassDef rewritten;
            if ("Lrikka/storageisolation/k;".equals(t)) {
                rewritten = patchServerK(cd);
                hitCounts[0]++;
            } else if ("Lrikka/storageisolation/server/e;".equals(t)) {
                rewritten = patchServerE(cd);
                hitCounts[1]++;
            } else if ("Lrikka/storageisolation/x2;".equals(t)) {
                rewritten = patchServerX2(cd);
                hitCounts[2]++;
            } else if ("Lrikka/storageisolation/j4;".equals(t)) {
                rewritten = patchServerJ4(cd);
                hitCounts[3]++;
            } else {
                rewritten = cd;
            }
            // Strip obfuscated debug info tables so patched DEX stays <= 0x50F00 bytes
            outClasses.add(stripDebugInfo(rewritten));
        }
        for (int i = 0; i < hitCounts.length; i++) {
            if (hitCounts[i] != 1) {
                throw new IOException("server-v355.dex patch target #" + i + " hit count=" + hitCounts[i]);
            }
        }
        for (ClassDef cd : compatDex.getClasses()) {
            outClasses.add(stripDebugInfo(cd));
        }

        return writeDexToBytes(outClasses);
    }

    // =========================================================================
    // main.dex class patchers
    // =========================================================================

    private static ClassDef patchSystemProcess(ClassDef cd) throws IOException {
        int patched = 0;
        List<Method> methods = new ArrayList<>();
        for (Method m : cd.getMethods()) {
            if ("<clinit>".equals(m.getName()) && m.getImplementation() != null) {
                MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
                impl.addInstruction(0, new BuilderInstruction35c(
                        Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                        mref(T_COMPAT, "initHiddenApiBypass", "V")));
                methods.add(replaceImpl(m, impl));
                patched++;
            } else if ("execTransact".equals(m.getName()) && m.getImplementation() != null) {
                MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
                List<BuilderInstruction> insns = impl.getInstructions();
                // 1. Insert preCheckSrBinder(p0) right before `sget-object ..., SystemProcess->c`
                int sgetIdx = -1;
                for (int i = 0; i < insns.size(); i++) {
                    if (isFieldOp(insns.get(i), Opcode.SGET_OBJECT, "Lrikka/storageisolation/SystemProcess;", "c")) {
                        sgetIdx = i;
                        break;
                    }
                }
                if (sgetIdx < 0) {
                    throw new IOException("SystemProcess.execTransact: sget c not found");
                }
                // Identify p0 (Parcel data), p1 (Parcel reply), p2 (const 0), p3 (scratch)
                int regP0 = ((OneRegisterInstruction) insns.get(1)).getRegisterA();
                int regP1 = ((OneRegisterInstruction) insns.get(3)).getRegisterA();
                int regP2 = ((OneRegisterInstruction) insns.get(4)).getRegisterA();
                int regP3 = ((OneRegisterInstruction) insns.get(sgetIdx)).getRegisterA();

                // 2. Find Parcel.setDataPosition(0) inside catch block to null-guard p1
                int setPosIdx = -1;
                for (int i = sgetIdx; i < insns.size(); i++) {
                    if (isMethodCall(insns.get(i), "Landroid/os/Parcel;", "setDataPosition")) {
                        setPosIdx = i;
                        break;
                    }
                }
                if (setPosIdx < 0 || setPosIdx + 2 >= insns.size()) {
                    throw new IOException("SystemProcess.execTransact: setDataPosition not found");
                }
                // Insert null guard first (higher index, doesn't shift sgetIdx)
                Label skipWrite = impl.newLabelForIndex(setPosIdx + 2);
                int setPosBranches = insertBeforeMovingBranches(impl, setPosIdx, Collections.<BuilderInstruction>singletonList(
                        new BuilderInstruction21t(Opcode.IF_EQZ, regP1, skipWrite)));
                if (setPosBranches < 1) {
                    throw new IOException("SystemProcess.execTransact: expected incoming branch to setDataPosition");
                }

                // Insert preCheckSrBinder right before sget-object, moving incoming `if-nez p0` branch
                // onto preCheckSrBinder while keeping try_start_c on sget-object.
                Label okLabel = impl.newLabelForIndex(sgetIdx);
                int sgetBranches = insertBeforeMovingBranches(impl, sgetIdx, Arrays.<BuilderInstruction>asList(
                        new BuilderInstruction35c(
                                Opcode.INVOKE_STATIC, 1, regP0, 0, 0, 0, 0,
                                mref(T_COMPAT, "preCheckSrBinder", "Z", "Landroid/os/Parcel;")),
                        new BuilderInstruction11x(Opcode.MOVE_RESULT, regP3),
                        new BuilderInstruction21t(Opcode.IF_NEZ, regP3, okLabel),
                        new BuilderInstruction11x(Opcode.RETURN, regP2)));
                if (sgetBranches < 1) {
                    throw new IOException("SystemProcess.execTransact: expected incoming branch to sget c");
                }

                methods.add(replaceImpl(m, impl));
                patched++;
            } else {
                methods.add(m);
            }
        }
        if (patched != 2) {
            throw new IOException("SystemProcess expected 2 patched methods, got " + patched);
        }
        return replaceMethods(cd, methods);
    }

    private static ClassDef patchU0(ClassDef cd) throws IOException {
        int patched = 0;
        List<Method> methods = new ArrayList<>();
        for (Method m : cd.getMethods()) {
            if ("invoke".equals(m.getName()) && m.getImplementation() != null) {
                MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
                List<BuilderInstruction> insns = impl.getInstructions();

                // 1. Replace `const-string v0, "getService"; invoke-virtual {p1, v0}, String->equals`
                int getSvcIdx = -1;
                for (int i = 0; i + 1 < insns.size(); i++) {
                    if (isConstString(insns.get(i), "getService")
                            && isMethodCall(insns.get(i + 1), "Ljava/lang/String;", "equals")) {
                        getSvcIdx = i;
                        break;
                    }
                }
                if (getSvcIdx < 0) {
                    throw new IOException("u0.invoke: getService equals check not found");
                }
                int regName = ((FiveRegisterInstruction) insns.get(getSvcIdx + 1)).getRegisterC();
                impl.replaceInstruction(getSvcIdx, new BuilderInstruction35c(
                        Opcode.INVOKE_STATIC, 1, regName, 0, 0, 0, 0,
                        mref(T_COMPAT, "isServiceQueryMethod", "Z", "Ljava/lang/String;")));
                impl.removeInstruction(getSvcIdx + 1);

                // 2. Replace both `array-length` + `if-ge` checks with CompatFix.hasMinArgs([Object, int)Z
                insns = impl.getInstructions();
                int lenChecks = 0;
                for (int i = 0; i + 2 < insns.size(); i++) {
                    if (insns.get(i).getOpcode() == Opcode.ARRAY_LENGTH) {
                        TwoRegisterInstruction al = (TwoRegisterInstruction) insns.get(i);
                        int regLen = al.getRegisterA();
                        int regArr = al.getRegisterB();
                        if (insns.get(i + 1).getOpcode() == Opcode.CONST_4
                                && insns.get(i + 2).getOpcode() == Opcode.IF_GE) {
                            // Pattern A (addService): array-length p1, p3; const/4 v0, 2; if-ge p1, v0, :cond_34
                            BuilderInstruction constInsn = insns.get(i + 1);
                            int regMin = ((OneRegisterInstruction) constInsn).getRegisterA();
                            Label tgt = ((BuilderOffsetInstruction) insns.get(i + 2)).getTarget();
                            impl.replaceInstruction(i, new BuilderInstruction11n(Opcode.CONST_4, regMin, 2));
                            impl.replaceInstruction(i + 1, new BuilderInstruction35c(
                                    Opcode.INVOKE_STATIC, 2, regArr, regMin, 0, 0, 0,
                                    mref(T_COMPAT, "hasMinArgs", "Z", "[Ljava/lang/Object;", "I")));
                            impl.replaceInstruction(i + 2, new BuilderInstruction11x(Opcode.MOVE_RESULT, regLen));
                            impl.addInstruction(i + 3, new BuilderInstruction21t(Opcode.IF_NEZ, regLen, tgt));
                            lenChecks++;
                            i += 3;
                        } else if (insns.get(i + 1).getOpcode() == Opcode.IF_GE) {
                            // Pattern B (getService): array-length p1, p3; if-ge p1, v2, :cond_70
                            TwoRegisterInstruction ifGe = (TwoRegisterInstruction) insns.get(i + 1);
                            int regMin = ifGe.getRegisterB();
                            Label tgt = ((BuilderOffsetInstruction) insns.get(i + 1)).getTarget();
                            impl.replaceInstruction(i, new BuilderInstruction35c(
                                    Opcode.INVOKE_STATIC, 2, regArr, regMin, 0, 0, 0,
                                    mref(T_COMPAT, "hasMinArgs", "Z", "[Ljava/lang/Object;", "I")));
                            impl.replaceInstruction(i + 1, new BuilderInstruction11x(Opcode.MOVE_RESULT, regLen));
                            impl.addInstruction(i + 2, new BuilderInstruction21t(Opcode.IF_NEZ, regLen, tgt));
                            lenChecks++;
                            i += 2;
                        }
                    }
                }
                if (lenChecks != 2) {
                    throw new IOException("u0.invoke: expected 2 array-length checks, got " + lenChecks);
                }

                // 3. Replace getService tail (instance-of IBinder -> wrapServiceResult)
                insns = impl.getInstructions();
                int instOfIdx = -1;
                for (int i = 0; i < insns.size(); i++) {
                    if (insns.get(i).getOpcode() == Opcode.INSTANCE_OF
                            && "Landroid/os/IBinder;".equals(((ReferenceInstruction) insns.get(i)).getReference().toString())) {
                        // Look for the one right after Method.invoke + move-result-object
                        if (i >= 2 && isMethodCall(insns.get(i - 2), "Ljava/lang/reflect/Method;", "invoke")
                                && insns.get(i - 1).getOpcode() == Opcode.MOVE_RESULT_OBJECT) {
                            instOfIdx = i;
                            break;
                        }
                    }
                }
                if (instOfIdx < 0) {
                    throw new IOException("u0.invoke: getService instance-of IBinder tail not found");
                }
                // Original tail from instOfIdx:
                //   instOfIdx+0: instance-of p3, p2, IBinder
                //   instOfIdx+1: if-nez p3, :cond_8a
                //   instOfIdx+2: return-object p2
                //   instOfIdx+3: check-cast p2, IBinder
                //   instOfIdx+4: invoke-virtual {p0, p1, p2}, u0->c(String, IBinder)IBinder
                //   instOfIdx+5: move-result-object p1
                //   instOfIdx+6: return-object p1
                FiveRegisterInstruction callC = (FiveRegisterInstruction) insns.get(instOfIdx + 4);
                int regThis = callC.getRegisterC();
                int regSvcName = callC.getRegisterD();
                int regResult = callC.getRegisterE();
                int regRet = ((OneRegisterInstruction) insns.get(instOfIdx + 5)).getRegisterA();
                impl.replaceInstruction(instOfIdx, new BuilderInstruction35c(
                        Opcode.INVOKE_STATIC, 3, regThis, regSvcName, regResult, 0, 0,
                        mref(T_COMPAT, "wrapServiceResult", "Ljava/lang/Object;",
                                "Lrikka/storageisolation/u0;", "Ljava/lang/String;", "Ljava/lang/Object;")));
                impl.replaceInstruction(instOfIdx + 1, new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, regRet));
                impl.replaceInstruction(instOfIdx + 2, new BuilderInstruction11x(Opcode.RETURN_OBJECT, regRet));
                // Remove old instOfIdx+3 .. instOfIdx+6 (4 instructions)
                for (int k = 0; k < 4; k++) {
                    impl.removeInstruction(instOfIdx + 3);
                }

                // 4. Route ALL Method.invoke calls in u0.invoke through CompatFix.invokeTarget
                insns = impl.getInstructions();
                int invokeCount = 0;
                for (int i = 0; i < insns.size(); i++) {
                    if (isMethodCall(insns.get(i), "Ljava/lang/reflect/Method;", "invoke")) {
                        FiveRegisterInstruction inv = (FiveRegisterInstruction) insns.get(i);
                        impl.replaceInstruction(i, new BuilderInstruction35c(
                                Opcode.INVOKE_STATIC, 3,
                                inv.getRegisterC(), inv.getRegisterD(), inv.getRegisterE(), 0, 0,
                                mref(T_COMPAT, "invokeTarget", "Ljava/lang/Object;",
                                        "Ljava/lang/reflect/Method;", "Ljava/lang/Object;", "[Ljava/lang/Object;")));
                        invokeCount++;
                    }
                }
                if (invokeCount != 8) {
                    throw new IOException("u0.invoke: expected 8 Method.invoke sites, got " + invokeCount);
                }

                methods.add(replaceImpl(m, impl));
                patched++;
            } else {
                methods.add(m);
            }
        }
        if (patched != 1) {
            throw new IOException("u0 expected 1 patched method, got " + patched);
        }
        return replaceMethods(cd, methods);
    }

    private static ClassDef patchM1(ClassDef cd) throws IOException {
        int patched = 0;
        List<Method> methods = new ArrayList<>();
        for (Method m : cd.getMethods()) {
            if ("transact".equals(m.getName()) && m.getImplementation() != null) {
                MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
                int regs = impl.getRegisterCount(); // 7: v0=0, v1=1, p0=2, p1=3, p2=4, p3=5, p4=6
                int regV0 = 0;
                int regP1 = regs - 4;
                int regP2 = regs - 3;
                int regP3 = regs - 2;
                Label cont = impl.newLabelForIndex(0);
                impl.addInstruction(0, new BuilderInstruction35c(
                        Opcode.INVOKE_STATIC, 3, regP1, regP2, regP3, 0, 0,
                        mref(T_COMPAT, "interceptVoldAppStorageDirs", "Z",
                                "I", "Landroid/os/Parcel;", "Landroid/os/Parcel;")));
                impl.addInstruction(1, new BuilderInstruction11x(Opcode.MOVE_RESULT, regV0));
                impl.addInstruction(2, new BuilderInstruction21t(Opcode.IF_EQZ, regV0, cont));
                impl.addInstruction(3, new BuilderInstruction11n(Opcode.CONST_4, regP1, 1));
                impl.addInstruction(4, new BuilderInstruction11x(Opcode.RETURN, regP1));
                methods.add(replaceImpl(m, impl));
                patched++;
            } else {
                methods.add(m);
            }
        }
        if (patched != 1) {
            throw new IOException("m1 expected 1 patched method, got " + patched);
        }
        return replaceMethods(cd, methods);
    }

    private static ClassDef patchA1(ClassDef cd) throws IOException {
        int patched = 0;
        List<Method> methods = new ArrayList<>();
        for (Method m : cd.getMethods()) {
            if ("a".equals(m.getName()) && m.getImplementation() != null) {
                MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
                List<BuilderInstruction> insns = impl.getInstructions();

                // 1. Action 1: replace sput-object a1->c + new z0 + linkToDeath with CompatFix.registerServiceBinder
                int sputIdx = -1;
                int linkIdx = -1;
                for (int i = 0; i < insns.size(); i++) {
                    if (isFieldOp(insns.get(i), Opcode.SPUT_OBJECT, "Lrikka/storageisolation/a1;", "c")) {
                        sputIdx = i;
                    } else if (sputIdx >= 0 && isMethodCall(insns.get(i), "Landroid/os/IBinder;", "linkToDeath")) {
                        linkIdx = i;
                        break;
                    }
                }
                if (sputIdx < 0 || linkIdx < 0 || linkIdx - sputIdx > 6) {
                    throw new IOException("a1.a: action 1 sput/linkToDeath not found");
                }
                int regBinder = ((OneRegisterInstruction) insns.get(sputIdx)).getRegisterA();
                int innerStartAddr = insns.get(sputIdx + 1).getLocation().getCodeAddress();
                int innerEndAddr = insns.get(linkIdx).getLocation().getCodeAddress();
                List<BuilderTryBlock> dropTries = new ArrayList<>();
                for (BuilderTryBlock tb : impl.getTryBlocks()) {
                    int s = tb.start.getCodeAddress();
                    if (s >= innerStartAddr && s <= innerEndAddr) {
                        dropTries.add(tb);
                    }
                }
                impl.replaceInstruction(sputIdx, new BuilderInstruction35c(
                        Opcode.INVOKE_STATIC, 1, regBinder, 0, 0, 0, 0,
                        mref(T_COMPAT, "registerServiceBinder", "V", "Landroid/os/IBinder;")));
                for (int i = sputIdx + 1; i <= linkIdx; i++) {
                    impl.removeInstruction(sputIdx + 1);
                }

                // 1b. Action 2: replace `sget-object reg, a1->c` immediately before `Parcel->writeStrongBinder`
                //     with `CompatFix.getAction2ServiceBinder()` so unisolated apps receive sNoopServiceStub.
                insns = impl.getInstructions();
                int action2SgetIdx = -1;
                for (int i = 0; i + 1 < insns.size(); i++) {
                    if (isFieldOp(insns.get(i), Opcode.SGET_OBJECT, "Lrikka/storageisolation/a1;", "c")
                            && isMethodCall(insns.get(i + 1), "Landroid/os/Parcel;", "writeStrongBinder")) {
                        action2SgetIdx = i;
                        break;
                    }
                }
                if (action2SgetIdx < 0) {
                    throw new IOException("a1.a: action 2 sget c before writeStrongBinder not found");
                }
                int regAction2Binder = ((OneRegisterInstruction) insns.get(action2SgetIdx)).getRegisterA();
                impl.replaceInstruction(action2SgetIdx, new BuilderInstruction35c(
                        Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                        mref(T_COMPAT, "getAction2ServiceBinder", "Landroid/os/IBinder;")));
                impl.addInstruction(action2SgetIdx + 1,
                        new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, regAction2Binder));

                // 2. Actions 7 & 8: replace IPackageManager.getInstalledPackages / getInstalledApplications
                patchA1InstalledAction(impl, "getInstalledPackages", dropTries);
                patchA1InstalledAction(impl, "getInstalledApplications", dropTries);

                List<BuilderTryBlock> keptTries = new ArrayList<>();
                for (BuilderTryBlock tb : impl.getTryBlocks()) {
                    if (!dropTries.contains(tb) && tb.getCodeUnitCount() > 0) {
                        keptTries.add(tb);
                    }
                }
                MethodImplementation cleanImpl = new ImmutableMethodImplementation(
                        impl.getRegisterCount(),
                        impl.getInstructions(),
                        keptTries,
                        impl.getDebugItems());
                methods.add(replaceImpl(m, cleanImpl));
                patched++;
            } else {
                methods.add(m);
            }
        }
        if (patched != 1) {
            throw new IOException("a1 expected 1 patched method, got " + patched);
        }
        return replaceMethods(cd, methods);
    }

    private static void patchA1InstalledAction(
            MutableMethodImplementation impl, String pmMethodName, List<BuilderTryBlock> dropTries) throws IOException {
        List<BuilderInstruction> insns = impl.getInstructions();
        // Locate invoke-interface IPackageManager->getInstalledPackages / getInstalledApplications
        int pmCallIdx = -1;
        for (int i = 0; i < insns.size(); i++) {
            if (isMethodCall(insns.get(i), "Landroid/content/pm/IPackageManager;", pmMethodName)) {
                pmCallIdx = i;
                break;
            }
        }
        if (pmCallIdx < 0) {
            throw new IOException("a1.a: " + pmMethodName + " call not found");
        }
        // Scan backward to the nearest Binder.clearCallingIdentity() + move-result-wide
        int tryStartIdx = -1;
        for (int i = pmCallIdx; i >= 2; i--) {
            if (isMethodCall(insns.get(i - 2), "Landroid/os/Binder;", "clearCallingIdentity")
                    && insns.get(i - 1).getOpcode() == Opcode.MOVE_RESULT_WIDE) {
                tryStartIdx = i;
                break;
            }
        }
        // Scan forward to the nearest Binder.restoreCallingIdentity(J)
        int restoreIdx = -1;
        for (int i = pmCallIdx; i < insns.size(); i++) {
            if (isMethodCall(insns.get(i), "Landroid/os/Binder;", "restoreCallingIdentity")) {
                restoreIdx = i;
                break;
            }
        }
        if (tryStartIdx < 0 || restoreIdx < 0) {
            throw new IOException("a1.a: try bounds not found for " + pmMethodName);
        }
        // Extract registers:
        //   f1.a() receiver register from first invoke-virtual f1->a() inside try block
        //   flags (long pair) and userId from pmCallIdx (first call is API>=33 (J,I) -> regs D,E,F=C,D,E,F? Let's read!)
        int regF1 = -1;
        for (int i = tryStartIdx; i < restoreIdx; i++) {
            if (isMethodCall(insns.get(i), "Lrikka/storageisolation/f1;", "a")) {
                regF1 = ((FiveRegisterInstruction) insns.get(i)).getRegisterC();
                break;
            }
        }
        // Find the 4-arg (long, int) call to pmMethodName (has 2 params J, I -> 4 register args: pm, flagsLo, flagsHi, userId)
        FiveRegisterInstruction longCall = null;
        for (int i = tryStartIdx; i < restoreIdx; i++) {
            if (isMethodCall(insns.get(i), "Landroid/content/pm/IPackageManager;", pmMethodName)) {
                FiveRegisterInstruction fc = (FiveRegisterInstruction) insns.get(i);
                if (fc.getRegisterCount() == 4) {
                    longCall = fc;
                    break;
                }
            }
        }
        // Find result List register from `ParcelableListSlice.<init>(List)` after restoreIdx
        int regList = -1;
        for (int i = restoreIdx + 1; i < Math.min(insns.size(), restoreIdx + 30); i++) {
            if (isMethodCall(insns.get(i), "Lrikka/parcelablelist/ParcelableListSlice;", "<init>")) {
                regList = ((FiveRegisterInstruction) insns.get(i)).getRegisterD();
                break;
            }
        }
        if (regF1 < 0 || longCall == null || regList < 0 || regList == regF1) {
            throw new IOException("a1.a: failed to resolve distinct registers for " + pmMethodName
                    + " (regF1=" + regF1 + ", regList=" + regList + ")");
        }
        int regFlagsLo = longCall.getRegisterD();
        int regFlagsHi = longCall.getRegisterE();
        int regUserId = longCall.getRegisterF();

        // Capture the outer catchall handler (which restores calling identity and rethrows)
        // and remove the two old try blocks inside [tryStartIdx .. restoreIdx)
        int spanStartAddr = insns.get(tryStartIdx).getLocation().getCodeAddress();
        int spanEndAddr = insns.get(restoreIdx).getLocation().getCodeAddress();
        Label outerCatchHandler = null;
        for (BuilderTryBlock tb : impl.getTryBlocks()) {
            int s = tb.start.getCodeAddress();
            int e = tb.end.getCodeAddress();
            if (s >= spanStartAddr && e <= spanEndAddr && tb.exceptionHandler.getExceptionType() == null) {
                int hAddr = tb.exceptionHandler.getHandler().getCodeAddress();
                if (hAddr > spanEndAddr) {
                    outerCatchHandler = tb.exceptionHandler.getHandler();
                }
            }
        }
        if (outerCatchHandler == null) {
            throw new IOException("a1.a: outer catchall handler not found for " + pmMethodName);
        }
        for (BuilderTryBlock tb : impl.getTryBlocks()) {
            int s = tb.start.getCodeAddress();
            int e = tb.end.getCodeAddress();
            if (s >= spanStartAddr && e <= spanEndAddr) {
                dropTries.add(tb);
            }
        }

        // Also locate `Integer.valueOf(regUserId)` right after restoreIdx to fix size logging
        int valOfIdx = -1;
        for (int i = restoreIdx + 1; i < Math.min(insns.size(), restoreIdx + 10); i++) {
            if (isMethodCall(insns.get(i), "Ljava/lang/Integer;", "valueOf")) {
                valOfIdx = i;
                break;
            }
        }
        if (valOfIdx < 0) {
            throw new IOException("a1.a: Integer.valueOf not found after " + pmMethodName);
        }
        int regLogInt = ((FiveRegisterInstruction) insns.get(valOfIdx)).getRegisterC();
        // Insert `invoke-interface {regList}, List->size()I; move-result regLogInt` BEFORE Integer.valueOf
        impl.addInstruction(valOfIdx, new BuilderInstruction35c(
                Opcode.INVOKE_INTERFACE, 1, regList, 0, 0, 0, 0,
                mref("Ljava/util/List;", "size", "I")));
        impl.addInstruction(valOfIdx + 1, new BuilderInstruction11x(Opcode.MOVE_RESULT, regLogInt));

        // Now replace instructions [tryStartIdx .. restoreIdx - 1] with our clean 5-insn call!
        List<BuilderInstruction> replacement = Arrays.asList(
                new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, regF1, 0, 0, 0, 0,
                        mref("Lrikka/storageisolation/f1;", "a", "Landroid/os/IInterface;")),
                new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, regList),
                new BuilderInstruction21c(Opcode.CONST_STRING, regF1, new ImmutableStringReference(pmMethodName)),
                new BuilderInstruction35c(Opcode.INVOKE_STATIC, 5, regList, regF1, regFlagsLo, regFlagsHi, regUserId,
                        mref(T_COMPAT, "getInstalledList", "Ljava/util/List;",
                                "Ljava/lang/Object;", "Ljava/lang/String;", "J", "I")),
                new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, regList)
        );
        int origSpan = restoreIdx - tryStartIdx;
        if (origSpan < replacement.size()) {
            throw new IOException("a1.a: unexpected short span for " + pmMethodName);
        }
        for (int k = 0; k < replacement.size(); k++) {
            impl.replaceInstruction(tryStartIdx + k, replacement.get(k));
        }
        for (int k = replacement.size(); k < origSpan; k++) {
            impl.removeInstruction(tryStartIdx + replacement.size());
        }
        // Re-attach single clean catchall covering our 5 replacement instructions -> outerCatchHandler
        impl.addCatch(
                impl.newLabelForIndex(tryStartIdx),
                impl.newLabelForIndex(tryStartIdx + replacement.size()),
                outerCatchHandler);
    }

    private static ClassDef patchQ0(ClassDef cd) throws IOException {
        int patched = 0;
        List<Method> methods = new ArrayList<>();
        for (Method m : cd.getMethods()) {
            if ("b".equals(m.getName())
                    && m.getParameterTypes().size() == 1
                    && "Lrikka/storageisolation/m;".equals(m.getParameterTypes().get(0))
                    && m.getImplementation() != null) {
                MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
                int regM = impl.getRegisterCount() - 1; // p1
                impl.addInstruction(0, new BuilderInstruction35c(
                        Opcode.INVOKE_STATIC, 1, regM, 0, 0, 0, 0,
                        mref(T_COMPAT, "guardMediaUpdate", "V", "Lrikka/storageisolation/m;")));
                methods.add(replaceImpl(m, impl));
                patched++;
            } else if (("d".equals(m.getName()) || "e".equals(m.getName())) && m.getImplementation() != null) {
                MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
                List<BuilderInstruction> insns = impl.getInstructions();
                int found = 0;
                for (int i = 0; i + 1 < insns.size(); i++) {
                    if (isConstString(insns.get(i), "external")
                            && isMethodCall(insns.get(i + 1), "Ljava/lang/String;", "equals")) {
                        int regVol = ((FiveRegisterInstruction) insns.get(i + 1)).getRegisterD();
                        impl.replaceInstruction(i, new BuilderInstruction35c(
                                Opcode.INVOKE_STATIC, 1, regVol, 0, 0, 0, 0,
                                mref(T_COMPAT, "isExternalVolume", "Z", "Ljava/lang/String;")));
                        impl.removeInstruction(i + 1);
                        found++;
                        break;
                    }
                }
                if (found != 1) {
                    throw new IOException("q0." + m.getName() + ": expected 1 external check, got " + found);
                }
                methods.add(replaceImpl(m, impl));
                patched++;
            } else if ("g".equals(m.getName())
                    && m.getParameterTypes().size() == 7
                    && "Landroid/content/ContentValues;".equals(m.getParameterTypes().get(6))
                    && m.getImplementation() != null) {
                MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
                int regs = impl.getRegisterCount(); // 32: p0=25..p2=27(uid)..p6=31(cv)
                int regUid = regs - 5;
                int regCv = regs - 1;
                impl.addInstruction(0, new BuilderInstruction22x(Opcode.MOVE_OBJECT_FROM16, 0, regCv));
                impl.addInstruction(1, new BuilderInstruction22x(Opcode.MOVE_FROM16, 1, regUid));
                impl.addInstruction(2, new BuilderInstruction35c(
                        Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0,
                        mref(T_COMPAT, "sanitizeMediaContentValues", "V",
                                "Landroid/content/ContentValues;", "I")));
                methods.add(replaceImpl(m, impl));
                patched++;
            } else if ("h".equals(m.getName())
                    && m.getParameterTypes().size() == 7
                    && "Ljava/lang/StringBuilder;".equals(m.getParameterTypes().get(5))
                    && m.getImplementation() != null) {
                MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
                List<BuilderInstruction> insns = impl.getInstructions();
                int ifLezIdx = -1;
                for (int i = 0; i + 2 < insns.size(); i++) {
                    if (isMethodCall(insns.get(i), "Ljava/util/ArrayList;", "size")
                            && insns.get(i + 1).getOpcode() == Opcode.MOVE_RESULT
                            && insns.get(i + 2).getOpcode() == Opcode.IF_LEZ) {
                        ifLezIdx = i + 2;
                        break;
                    }
                }
                if (ifLezIdx < 0) {
                    throw new IOException("q0.h: ArrayList.size() if-lez not found");
                }
                int emptyIdx = ((BuilderOffsetInstruction) insns.get(ifLezIdx)).getTarget().getLocation().getIndex();
                int regs = impl.getRegisterCount(); // 23: p0=16(cfg), p2=18(userId); v2=sb, v3=args
                int regCfg = regs - 7;
                int regUserId = regs - 5;
                int moved = insertBeforeMovingBranches(impl, emptyIdx, Arrays.<BuilderInstruction>asList(
                        new BuilderInstruction22x(Opcode.MOVE_OBJECT_FROM16, 9, regCfg),
                        new BuilderInstruction22x(Opcode.MOVE_FROM16, 10, regUserId),
                        new BuilderInstruction35c(
                                Opcode.INVOKE_STATIC, 4, 2, 3, 9, 10, 0,
                                mref(T_COMPAT, "appendNoFolderMediaFilter", "V",
                                        "Ljava/lang/StringBuilder;", "Ljava/util/ArrayList;",
                                        "Lrikka/storageisolation/ModulePackageConfig;", "I"))));
                if (moved < 1) {
                    throw new IOException("q0.h: expected incoming if-lez branch to empty-folder target");
                }
                methods.add(replaceImpl(m, impl));
                patched++;
            } else {
                methods.add(m);
            }
        }
        if (patched != 5) {
            throw new IOException("q0 expected 5 patched methods (b, d, e, g, h), got " + patched);
        }
        return replaceMethods(cd, methods);
    }

    private static ClassDef patchS(ClassDef cd) throws IOException {
        int patched = 0;
        List<Method> methods = new ArrayList<>();
        for (Method m : cd.getMethods()) {
            if ("onTransact".equals(m.getName()) && m.getImplementation() != null) {
                MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
                int regs = impl.getRegisterCount(); // 7: v0=0, v1=1, p0=2..p4=6
                int regV0 = 0;
                int regP0 = regs - 5;
                int regP1 = regs - 4;
                int regP2 = regs - 3;
                int regP3 = regs - 2;
                int regP4 = regs - 1;
                Label cont = impl.newLabelForIndex(0);
                impl.addInstruction(0, new BuilderInstruction35c(
                        Opcode.INVOKE_STATIC, 5, regP0, regP1, regP2, regP3, regP4,
                        mref(T_COMPAT, "guardContentProviderTransact", "Z",
                                "Lrikka/storageisolation/s;", "I", "Landroid/os/Parcel;", "Landroid/os/Parcel;", "I")));
                impl.addInstruction(1, new BuilderInstruction11x(Opcode.MOVE_RESULT, regV0));
                impl.addInstruction(2, new BuilderInstruction21t(Opcode.IF_EQZ, regV0, cont));
                impl.addInstruction(3, new BuilderInstruction11n(Opcode.CONST_4, regV0, 1));
                impl.addInstruction(4, new BuilderInstruction11x(Opcode.RETURN, regV0));
                methods.add(replaceImpl(m, impl));
                patched++;
            } else {
                methods.add(m);
            }
        }
        if (patched != 1) {
            throw new IOException("s expected 1 patched onTransact, got " + patched);
        }
        return replaceMethods(cd, methods);
    }

    private static ClassDef patchV(ClassDef cd) throws IOException {
        int patched = 0;
        List<Method> methods = new ArrayList<>();
        for (Method m : cd.getMethods()) {
            if ("f".equals(m.getName())
                    && m.getParameterTypes().size() == 3
                    && "Landroid/content/ContentValues;".equals(m.getParameterTypes().get(2))
                    && m.getImplementation() != null) {
                MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
                int regCv = impl.getRegisterCount() - 1; // p2 = v15
                impl.addInstruction(0, new BuilderInstruction35c(
                        Opcode.INVOKE_STATIC, 1, regCv, 0, 0, 0, 0,
                        mref(T_COMPAT, "sanitizeDownloadHint", "V", "Landroid/content/ContentValues;")));
                methods.add(replaceImpl(m, impl));
                patched++;
            } else {
                methods.add(m);
            }
        }
        if (patched != 1) {
            throw new IOException("v expected 1 patched f, got " + patched);
        }
        return replaceMethods(cd, methods);
    }

    private static ClassDef patchCursorWrapperGetString(ClassDef cd, boolean isFirstSuper) throws IOException {
        int patched = 0;
        List<Method> methods = new ArrayList<>();
        for (Method m : cd.getMethods()) {
            if ("getString".equals(m.getName()) && m.getImplementation() != null) {
                MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
                List<BuilderInstruction> insns = impl.getInstructions();
                int seen = 0;
                int targetMoveIdx = -1;
                for (int i = 0; i + 1 < insns.size(); i++) {
                    if (insns.get(i).getOpcode() == Opcode.INVOKE_SUPER
                            && isMethodCall(insns.get(i), "Landroid/database/CursorWrapper;", "getString")
                            && insns.get(i + 1).getOpcode() == Opcode.MOVE_RESULT_OBJECT) {
                        seen++;
                        if ((isFirstSuper && seen == 1) || (!isFirstSuper && seen == 2)) {
                            targetMoveIdx = i + 1;
                            break;
                        }
                    }
                }
                if (targetMoveIdx < 0) {
                    throw new IOException(cd.getType() + ".getString: super.getString target not found");
                }
                int regStr = ((OneRegisterInstruction) insns.get(targetMoveIdx)).getRegisterA();
                Label nonNull = impl.newLabelForIndex(targetMoveIdx + 1);
                impl.addInstruction(targetMoveIdx + 1, new BuilderInstruction21t(Opcode.IF_NEZ, regStr, nonNull));
                impl.addInstruction(targetMoveIdx + 2, new BuilderInstruction11x(Opcode.RETURN_OBJECT, regStr));
                methods.add(replaceImpl(m, impl));
                patched++;
            } else {
                methods.add(m);
            }
        }
        if (patched != 1) {
            throw new IOException(cd.getType() + " expected 1 patched getString, got " + patched);
        }
        return replaceMethods(cd, methods);
    }

    private static ClassDef patchClient(ClassDef cd, boolean publish) throws IOException {
        List<Method> methods = new ArrayList<>();
        int hits = 0;
        for (Method m : cd.getMethods()) {
            if (m.getImplementation() == null || !(publish ? "run" : "onTransact").equals(m.getName())) {
                methods.add(m);
                continue;
            }
            MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
            List<BuilderInstruction> code = impl.getInstructions();
            for (int i = 0; i < code.size(); i++) {
                BuilderInstruction insn = code.get(i);
                if (publish ? isFieldOp(insn, Opcode.SPUT_OBJECT, "Lrikka/storageisolation/d1;", "b")
                        : isMethodCall(insn, "Ljava/util/List;", "iterator")) {
                    int reg = publish ? ((OneRegisterInstruction) insn).getRegisterA()
                            : ((FiveRegisterInstruction) insn).getRegisterC();
                    impl.replaceInstruction(i, new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, reg, 0, 0, 0, 0,
                            publish ? mref(T_COMPAT, "publishClient", "V", "Lrikka/storageisolation/i0;")
                                    : mref(T_COMPAT, "installSnapshot", "Ljava/util/Iterator;", "Ljava/util/List;")));
                    hits++;
                }
            }
            methods.add(replaceImpl(m, impl));
        }
        if (hits != 1) throw new IOException(cd.getType() + " client hook count=" + hits);
        return replaceMethods(cd, methods);
    }

    private static ClassDef patchC1(ClassDef cd) throws IOException {
        int patched = 0;
        List<Method> methods = new ArrayList<>();
        for (Method m : cd.getMethods()) {
            if ("binderDied".equals(m.getName()) && m.getImplementation() != null) {
                MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
                List<BuilderInstruction> insns = impl.getInstructions();
                int sgetIdx = -1;
                for (int i = 0; i + 1 < insns.size(); i++) {
                    if (isFieldOp(insns.get(i), Opcode.SGET_OBJECT, "Lrikka/storageisolation/d1;", "a")
                            && isMethodCall(insns.get(i + 1), "Ljava/util/Map;", "clear")) {
                        sgetIdx = i;
                        break;
                    }
                }
                if (sgetIdx < 0) {
                    throw new IOException("c1.binderDied: d1.a.clear() not found");
                }
                // Only the current connection may schedule a reconnect. Preserve the last policy.
                impl.replaceInstruction(sgetIdx, new BuilderInstruction10x(Opcode.NOP));
                impl.replaceInstruction(sgetIdx + 1, new BuilderInstruction10x(Opcode.NOP));
                int binder = ((TwoRegisterInstruction) insns.get(0)).getRegisterA();
                Label current = impl.newLabelForIndex(1);
                impl.addInstruction(1, new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, binder, 0, 0, 0, 0,
                        mref(T_COMPAT, "onClientBinderDied", "Z", "Landroid/os/IBinder;")));
                impl.addInstruction(2, new BuilderInstruction11x(Opcode.MOVE_RESULT, 1));
                impl.addInstruction(3, new BuilderInstruction21t(Opcode.IF_NEZ, 1, current));
                impl.addInstruction(4, new BuilderInstruction10x(Opcode.RETURN_VOID));
                methods.add(replaceImpl(m, impl));
                patched++;
            } else {
                methods.add(m);
            }
        }
        if (patched != 1) {
            throw new IOException("c1 expected 1 patched method, got " + patched);
        }
        return replaceMethods(cd, methods);
    }

    // =========================================================================
    // server-v355.dex class patchers
    // =========================================================================

    private static ClassDef patchServerK(ClassDef cd) throws IOException {
        int patched = 0;
        List<Method> methods = new ArrayList<>();
        for (Method m : cd.getMethods()) {
            if (m.getImplementation() != null && containsMethodCall(m.getImplementation(),
                    "Landroid/content/pm/IPackageManager;", "getInstalledPackages")) {
                MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
                patchServerInstalledHelper(impl, "getInstalledPackages");
                methods.add(replaceImpl(m, impl));
                patched++;
            } else {
                methods.add(m);
            }
        }
        if (patched != 1) {
            throw new IOException("server k expected 1 getInstalledPackages method, got " + patched);
        }
        return replaceMethods(cd, methods);
    }

    private static ClassDef patchServerE(ClassDef cd) throws IOException {
        int patchedGetApps = 0;
        int patchedInsertFm = 0;
        int patchedMediaHook = 0;
        List<Method> methods = new ArrayList<>();
        for (Method m : cd.getMethods()) {
            if (m.getImplementation() != null && containsMethodCall(m.getImplementation(),
                    "Landroid/content/pm/IPackageManager;", "getInstalledApplications")) {
                MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
                patchServerInstalledHelper(impl, "getInstalledApplications");
                methods.add(replaceImpl(m, impl));
                patchedGetApps++;
            } else if ("l".equals(m.getName())
                    && m.getParameterTypes().size() == 4
                    && "Ljava/lang/String;".equals(m.getParameterTypes().get(0))
                    && "I".equals(m.getParameterTypes().get(3))
                    && m.getImplementation() != null) {
                MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
                List<BuilderInstruction> insns = impl.getInstructions();
                int uidMoveIdx = -1;
                for (int i = 0; i + 1 < insns.size(); i++) {
                    if (isMethodCall(insns.get(i), "Landroid/os/Binder;", "getCallingUid")
                            && insns.get(i + 1).getOpcode() == Opcode.MOVE_RESULT) {
                        uidMoveIdx = i + 1;
                        break;
                    }
                }
                if (uidMoveIdx < 0) {
                    throw new IOException("server/e.l: getCallingUid not found");
                }
                int regUid = ((OneRegisterInstruction) insns.get(uidMoveIdx)).getRegisterA();
                int regTmp = (regUid == 0) ? 1 : 0; // v1 is unused before clearCallingIdentity
                Label okLbl = impl.newLabelForIndex(uidMoveIdx + 1);
                impl.addInstruction(uidMoveIdx + 1, new BuilderInstruction35c(
                        Opcode.INVOKE_STATIC, 2, regUid, impl.getRegisterCount() - 4, 0, 0, 0,
                        mref(T_SERVER_COMPAT, "canInsertFileMonitor", "Z", "I", "Ljava/lang/String;")));
                impl.addInstruction(uidMoveIdx + 2, new BuilderInstruction11x(Opcode.MOVE_RESULT, regTmp));
                impl.addInstruction(uidMoveIdx + 3, new BuilderInstruction21t(Opcode.IF_NEZ, regTmp, okLbl));
                impl.addInstruction(uidMoveIdx + 4, new BuilderInstruction10x(Opcode.RETURN_VOID));
                methods.add(replaceImpl(m, impl));
                patchedInsertFm++;
            } else if ("y".equals(m.getName())
                    && m.getParameterTypes().size() == 4
                    && "I".equals(m.getParameterTypes().get(0))
                    && "I".equals(m.getParameterTypes().get(1))
                    && m.getImplementation() != null) {
                MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
                List<BuilderInstruction> insns = impl.getInstructions();
                // Locate `invoke-static {v0, v14}, v2->后方鱼雷接近; move-result v14; if-eqz v14, :skip`
                int ifEqzIdx = -1;
                int regUid = -1;
                for (int i = 0; i + 2 < insns.size(); i++) {
                    if (isMethodCall(insns.get(i), "Lrikka/storageisolation/v2;", "\u540e\u65b9\u9c7c\u96f7\u63a5\u8fd1")
                            && insns.get(i + 1).getOpcode() == Opcode.MOVE_RESULT
                            && insns.get(i + 2).getOpcode() == Opcode.IF_EQZ) {
                        regUid = ((FiveRegisterInstruction) insns.get(i)).getRegisterC();
                        ifEqzIdx = i + 2;
                        break;
                    }
                }
                if (ifEqzIdx < 0 || regUid < 0) {
                    throw new IOException("server/e.y: v2.isMediaProviderUid check not found");
                }
                // Instruction 0 is `move-object/from16 v1, p0` -> read destination register holding `this`
                int regThis = ((TwoRegisterInstruction) insns.get(0)).getRegisterA();
                // Insert right after `if-eqz` (fall-through inside the MediaProvider-only branch)
                impl.addInstruction(ifEqzIdx + 1, new BuilderInstruction35c(
                        Opcode.INVOKE_STATIC, 2, regThis, regUid, 0, 0, 0,
                        mref(T_SERVER_COMPAT, "onMediaProviderStarted", "V",
                                "Lrikka/storageisolation/server/e;", "I")));
                methods.add(replaceImpl(m, impl));
                patchedMediaHook++;
            } else {
                methods.add(m);
            }
        }
        if (patchedGetApps != 1 || patchedInsertFm != 1 || patchedMediaHook != 1) {
            throw new IOException("server/e patch counts mismatch: getApps=" + patchedGetApps
                    + ", l=" + patchedInsertFm + ", y=" + patchedMediaHook);
        }
        return replaceMethods(cd, methods);
    }

    private static void patchServerInstalledHelper(MutableMethodImplementation impl, String pmMethodName) throws IOException {
        List<BuilderInstruction> insns = impl.getInstructions();
        // Find the try block wrapping IPackageManager->getInstalledPackages / getInstalledApplications
        int pmCallIdx = -1;
        FiveRegisterInstruction longCall = null;
        for (int i = 0; i < insns.size(); i++) {
            if (isMethodCall(insns.get(i), "Landroid/content/pm/IPackageManager;", pmMethodName)) {
                FiveRegisterInstruction fc = (FiveRegisterInstruction) insns.get(i);
                if (fc.getRegisterCount() == 4) {
                    pmCallIdx = i;
                    longCall = fc;
                    break;
                }
            }
        }
        if (pmCallIdx < 0 || longCall == null) {
            throw new IOException("server " + pmMethodName + ": long call not found");
        }
        // Locate the containing try block
        BuilderTryBlock targetTry = null;
        int pmAddr = insns.get(pmCallIdx).getLocation().getCodeAddress();
        for (BuilderTryBlock tb : impl.getTryBlocks()) {
            int s = tb.start.getCodeAddress();
            int e = tb.end.getCodeAddress();
            if (s <= pmAddr && pmAddr < e) {
                targetTry = tb;
                break;
            }
        }
        if (targetTry == null) {
            throw new IOException("server " + pmMethodName + ": containing try block not found");
        }
        int startIdx = targetTry.start.getLocation().getIndex();
        int endIdx = targetTry.end.getLocation().getIndex();
        int catchIdx = targetTry.exceptionHandler.getHandler().getLocation().getIndex();

        // Extract `f4->pmField` (SGET_OBJECT on f4) and `t4->getInterface()` (INVOKE_VIRTUAL on t4)
        FieldReference f4Field = null;
        MethodReference t4Get = null;
        int regRes = -1;
        for (int i = startIdx; i < endIdx; i++) {
            BuilderInstruction bi = insns.get(i);
            if (bi.getOpcode() == Opcode.SGET_OBJECT
                    && "Lrikka/storageisolation/f4;".equals(((FieldReference) ((ReferenceInstruction) bi).getReference()).getDefiningClass())) {
                f4Field = (FieldReference) ((ReferenceInstruction) bi).getReference();
            } else if (bi.getOpcode() == Opcode.INVOKE_VIRTUAL
                    && "Lrikka/storageisolation/t4;".equals(((MethodReference) ((ReferenceInstruction) bi).getReference()).getDefiningClass())) {
                t4Get = (MethodReference) ((ReferenceInstruction) bi).getReference();
            } else if (isMethodCall(bi, "Landroid/content/pm/ParceledListSlice;", "getList")
                    && i + 1 < endIdx && insns.get(i + 1).getOpcode() == Opcode.MOVE_RESULT_OBJECT) {
                regRes = ((OneRegisterInstruction) insns.get(i + 1)).getRegisterA();
            }
        }
        if (f4Field == null || t4Get == null || regRes < 0) {
            throw new IOException("server " + pmMethodName + ": failed to inspect f4/t4/regRes");
        }
        // Check catch block's target register (from `Collections.emptyList(); move-result-object regRes`)
        // And pick a scratch register for const-string pmMethodName that does not collide with regRes, flagsLo, flagsHi, userId
        int regFlagsLo = longCall.getRegisterD();
        int regFlagsHi = longCall.getRegisterE();
        int regUserId = longCall.getRegisterF();
        int regName = -1;
        for (int r = 0; r < Math.min(16, impl.getRegisterCount()); r++) {
            if (r != regRes && r != regFlagsLo && r != regFlagsHi && r != regUserId) {
                // Avoid clobbering v0 in server/e if v0 holds `new ParcelableListSlice` (check if r==0 is live)
                if ("getInstalledApplications".equals(pmMethodName) && r == 0) {
                    continue;
                }
                regName = r;
                break;
            }
        }
        if (regName < 0) {
            throw new IOException("server " + pmMethodName + ": no free scratch register");
        }

        // Replace [startIdx .. endIdx - 1] with our 6-instruction call to ServerCompatFix.getInstalledList
        List<BuilderInstruction> rep = Arrays.asList(
                new BuilderInstruction21c(Opcode.SGET_OBJECT, regRes, f4Field),
                new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, regRes, 0, 0, 0, 0, t4Get),
                new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, regRes),
                new BuilderInstruction21c(Opcode.CONST_STRING, regName, new ImmutableStringReference(pmMethodName)),
                new BuilderInstruction35c(Opcode.INVOKE_STATIC, 5, regRes, regName, regFlagsLo, regFlagsHi, regUserId,
                        mref(T_SERVER_COMPAT, "getInstalledList", "Ljava/util/List;",
                                "Ljava/lang/Object;", "Ljava/lang/String;", "J", "I")),
                new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, regRes)
        );
        int origSpan = endIdx - startIdx;
        if (origSpan < rep.size()) {
            throw new IOException("server " + pmMethodName + ": try block too small (" + origSpan + ")");
        }
        for (int k = 0; k < rep.size(); k++) {
            impl.replaceInstruction(startIdx + k, rep.get(k));
        }
        for (int k = rep.size(); k < origSpan; k++) {
            impl.removeInstruction(startIdx + rep.size());
        }
        // Verify catch block still has Collections.emptyList() -> jump target intact
        if (catchIdx <= startIdx) {
            throw new IOException("server " + pmMethodName + ": unexpected catch layout");
        }
    }

    private static ClassDef patchServerX2(ClassDef cd) throws IOException {
        int patchedUidOps = 0;
        int patchedPkgOps = 0;
        int patchedGrant = 0;
        int patchedRevoke = 0;
        List<Method> methods = new ArrayList<>();
        for (Method m : cd.getMethods()) {
            MethodImplementation mi = m.getImplementation();
            if (mi == null) {
                methods.add(m);
                continue;
            }
            if (containsMethodCall(mi, "Lcom/android/internal/app/IAppOpsService;", "getUidOps")) {
                MutableMethodImplementation impl = new MutableMethodImplementation(mi);
                patchAppOpsNullReturn(impl, "setUidMode");
                methods.add(replaceImpl(m, impl));
                patchedUidOps++;
            } else if (containsMethodCall(mi, "Lcom/android/internal/app/IAppOpsService;", "getOpsForPackage")) {
                MutableMethodImplementation impl = new MutableMethodImplementation(mi);
                patchAppOpsNullReturn(impl, "setMode");
                methods.add(replaceImpl(m, impl));
                patchedPkgOps++;
            } else if (containsString(mi, "android.permission.READ_MEDIA_IMAGES")
                    && containsString(mi, "grantPermissions: applicationInfo of %s is null")) {
                MutableMethodImplementation impl = new MutableMethodImplementation(mi);
                List<BuilderInstruction> insns = impl.getInstructions();
                // Insert ServerCompatFix.grantAndroid13PlusMediaPerms(p0, p1, p2, p3) right before
                // the `sget v1, Build$VERSION->SDK_INT` that immediately precedes `READ_MEDIA_IMAGES`
                int imgStrIdx = findConstString(insns, "android.permission.READ_MEDIA_IMAGES");
                int sdkGetIdx = -1;
                for (int i = imgStrIdx - 1; i >= Math.max(0, imgStrIdx - 6); i--) {
                    if (isFieldOp(insns.get(i), Opcode.SGET, "Landroid/os/Build$VERSION;", "SDK_INT")) {
                        sdkGetIdx = i;
                        break;
                    }
                }
                if (sdkGetIdx < 0) {
                    throw new IOException("x2.grantPermissions: SDK_INT sget before READ_MEDIA_IMAGES not found");
                }
                int regs = impl.getRegisterCount();
                int p0 = regs - 4, p1 = regs - 3, p2 = regs - 2, p3 = regs - 1;
                int moved = insertBeforeMovingBranches(impl, sdkGetIdx, Collections.<BuilderInstruction>singletonList(
                        new BuilderInstruction35c(
                                Opcode.INVOKE_STATIC, 4, p0, p1, p2, p3, 0,
                                mref(T_SERVER_COMPAT, "grantAndroid13PlusMediaPerms", "V",
                                        "Landroid/content/pm/PackageInfo;", "Ljava/lang/String;", "I", "I"))));
                if (moved < 1) {
                    throw new IOException("x2.grantPermissions: expected incoming branch to SDK_INT check");
                }
                methods.add(replaceImpl(m, impl));
                patchedGrant++;
            } else if (containsString(mi, "android.permission.READ_MEDIA_IMAGES")
                    && containsString(mi, "revokePermissions: pi.applicationInfo is null")) {
                MutableMethodImplementation impl = new MutableMethodImplementation(mi);
                List<BuilderInstruction> insns = impl.getInstructions();
                // Insert ServerCompatFix.revokeAndroid14PlusMediaPerms(p0, p1, p2) right before
                // `const/16 p3, 0x21` preceding `READ_MEDIA_IMAGES`
                int imgStrIdx = findConstString(insns, "android.permission.READ_MEDIA_IMAGES");
                int const33Idx = -1;
                for (int i = imgStrIdx - 1; i >= Math.max(0, imgStrIdx - 4); i--) {
                    if (insns.get(i).getOpcode() == Opcode.CONST_16) {
                        const33Idx = i;
                        break;
                    }
                }
                if (const33Idx < 0) {
                    throw new IOException("x2.revokePermissions: const/16 0x21 before READ_MEDIA_IMAGES not found");
                }
                int regs = impl.getRegisterCount();
                int p0 = regs - 4, p1 = regs - 3, p2 = regs - 2;
                int moved = insertBeforeMovingBranches(impl, const33Idx, Collections.<BuilderInstruction>singletonList(
                        new BuilderInstruction35c(
                                Opcode.INVOKE_STATIC, 3, p0, p1, p2, 0, 0,
                                mref(T_SERVER_COMPAT, "revokeAndroid14PlusMediaPerms", "V",
                                        "Landroid/content/pm/PackageInfo;", "Ljava/lang/String;", "I"))));
                if (moved < 1) {
                    throw new IOException("x2.revokePermissions: expected incoming branch to SDK_INT>=33 check");
                }
                methods.add(replaceImpl(m, impl));
                patchedRevoke++;
            } else {
                methods.add(m);
            }
        }
        if (patchedUidOps != 1 || patchedPkgOps != 1 || patchedGrant != 1 || patchedRevoke != 1) {
            throw new IOException("x2 patch counts mismatch: uid=" + patchedUidOps
                    + ", pkg=" + patchedPkgOps + ", grant=" + patchedGrant + ", revoke=" + patchedRevoke);
        }
        return replaceMethods(cd, methods);
    }

    private static void patchAppOpsNullReturn(MutableMethodImplementation impl, String setMethodName) throws IOException {
        List<BuilderInstruction> insns = impl.getInstructions();
        // Find `if-eq mode, targetMode, :return` right before `invoke-virtual t4->get()` + `setUidMode`/`setMode`
        int setIdx = -1;
        for (int i = 0; i < insns.size(); i++) {
            if (isMethodCall(insns.get(i), "Lcom/android/internal/app/IAppOpsService;", setMethodName)) {
                setIdx = i;
                break;
            }
        }
        int ifEqIdx = -1;
        for (int i = setIdx - 1; i >= 0; i--) {
            if (insns.get(i).getOpcode() == Opcode.IF_EQ) {
                ifEqIdx = i;
                break;
            }
        }
        if (setIdx < 0 || ifEqIdx < 0) {
            throw new IOException("x2." + setMethodName + ": if-eq guard not found");
        }
        Label retTarget = ((BuilderOffsetInstruction) insns.get(ifEqIdx)).getTarget();
        Label setLabel = impl.newLabelForIndex(ifEqIdx + 1);

        // Redirect all 4 preceding null/isEmpty branches (`if-eqz` / `if-nez`) that jumped to retTarget -> setLabel!
        int redirected = 0;
        for (int i = 0; i < ifEqIdx; i++) {
            BuilderInstruction bi = insns.get(i);
            Opcode op = bi.getOpcode();
            if ((op == Opcode.IF_EQZ || op == Opcode.IF_NEZ)
                    && ((BuilderOffsetInstruction) bi).getTarget().getLocation() == retTarget.getLocation()) {
                int regA = ((OneRegisterInstruction) bi).getRegisterA();
                impl.replaceInstruction(i, new BuilderInstruction21t(op, regA, setLabel));
                redirected++;
            }
        }
        if (redirected != 4) {
            throw new IOException("x2." + setMethodName + ": expected 4 null/empty branches, redirected " + redirected);
        }
    }

    private static ClassDef patchServerJ4(ClassDef cd) throws IOException {
        int patched = 0;
        List<Method> methods = new ArrayList<>();
        for (Method m : cd.getMethods()) {
            if ("<init>".equals(m.getName()) && m.getImplementation() != null) {
                MutableMethodImplementation impl = new MutableMethodImplementation(m.getImplementation());
                List<BuilderInstruction> insns = impl.getInstructions();
                int appInfoIdx = -1;
                FieldReference byteField = null;
                int regThis = -1;
                int regPi = -1;
                for (int i = 0; i < insns.size(); i++) {
                    BuilderInstruction bi = insns.get(i);
                    if (bi.getOpcode() == Opcode.IPUT_BYTE) {
                        byteField = (FieldReference) ((ReferenceInstruction) bi).getReference();
                        regThis = ((TwoRegisterInstruction) bi).getRegisterB();
                    } else if (isFieldOp(bi, Opcode.IGET_OBJECT, "Landroid/content/pm/PackageInfo;", "applicationInfo")) {
                        appInfoIdx = i;
                        regPi = ((TwoRegisterInstruction) bi).getRegisterB();
                        break;
                    }
                }
                if (appInfoIdx < 0 || byteField == null || regThis < 0 || regPi < 0 || regThis == regPi) {
                    throw new IOException("j4.<init>: applicationInfo or byte field not found");
                }
                int regV0 = 0; // v0 is dead at join point before applicationInfo fetch
                int moved = insertBeforeMovingBranches(impl, appInfoIdx, Arrays.<BuilderInstruction>asList(
                        new BuilderInstruction22c(Opcode.IGET_BYTE, regV0, regThis, byteField),
                        new BuilderInstruction35c(
                                Opcode.INVOKE_STATIC, 2, regV0, regPi, 0, 0, 0,
                                mref(T_SERVER_COMPAT, "adjustStoragePermFlags", "B", "B", "Landroid/content/pm/PackageInfo;")),
                        new BuilderInstruction11x(Opcode.MOVE_RESULT, regV0),
                        new BuilderInstruction22c(Opcode.IPUT_BYTE, regV0, regThis, byteField)));
                if (moved < 1) {
                    throw new IOException("j4.<init>: expected incoming branch to applicationInfo fetch");
                }
                methods.add(replaceImpl(m, impl));
                patched++;
            } else {
                methods.add(m);
            }
        }
        if (patched != 1) {
            throw new IOException("j4 expected 1 patched <init>, got " + patched);
        }
        return replaceMethods(cd, methods);
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    private static int insertBeforeMovingBranches(
            MutableMethodImplementation impl, int idx, List<BuilderInstruction> toInsert) throws IOException {
        MethodLocation oldLoc = impl.getInstructions().get(idx).getLocation();
        for (int k = 0; k < toInsert.size(); k++) {
            impl.addInstruction(idx + k, toInsert.get(k));
        }
        Label newEntry = impl.newLabelForIndex(idx);
        List<BuilderInstruction> insns = impl.getInstructions();
        int retargeted = 0;
        for (int i = 0; i < insns.size(); i++) {
            if (i >= idx && i < idx + toInsert.size()) {
                continue; // Do not retarget our own newly inserted instructions
            }
            BuilderInstruction bi = insns.get(i);
            if (bi instanceof BuilderOffsetInstruction) {
                BuilderOffsetInstruction boi = (BuilderOffsetInstruction) bi;
                if (boi.getTarget().getLocation() == oldLoc) {
                    impl.replaceInstruction(i, retargetBranch(boi, newEntry));
                    retargeted++;
                }
            }
        }
        return retargeted;
    }

    private static BuilderInstruction retargetBranch(BuilderOffsetInstruction boi, Label target) throws IOException {
        Opcode op = boi.getOpcode();
        switch (op.format) {
            case Format10t:
                return new BuilderInstruction10t(op, target);
            case Format20t:
                return new BuilderInstruction20t(op, target);
            case Format30t:
                return new BuilderInstruction30t(op, target);
            case Format21t:
                return new BuilderInstruction21t(op, ((OneRegisterInstruction) boi).getRegisterA(), target);
            case Format22t:
                TwoRegisterInstruction tri = (TwoRegisterInstruction) boi;
                return new BuilderInstruction22t(op, tri.getRegisterA(), tri.getRegisterB(), target);
            default:
                throw new IOException("Unsupported branch opcode format for retargeting: " + op);
        }
    }

    private static byte[] writeDexToBytes(List<ClassDef> classes) throws IOException {
        DexFile dexFile = new ImmutableDexFile(DEX_OPCODES, classes);
        MemoryDataStore store = new MemoryDataStore();
        DexPool.writeTo(store, dexFile);
        return Arrays.copyOf(store.getBuffer(), store.getSize());
    }

    private static ClassDef stripDebugInfo(ClassDef cd) {
        List<Method> stripped = new ArrayList<>();
        for (Method m : cd.getMethods()) {
            MethodImplementation mi = m.getImplementation();
            if (mi == null) {
                stripped.add(m);
            } else {
                MethodImplementation clean = new ImmutableMethodImplementation(
                        mi.getRegisterCount(),
                        mi.getInstructions(),
                        mi.getTryBlocks(),
                        Collections.<DebugItem>emptyList());
                stripped.add(replaceImpl(m, clean));
            }
        }
        return new ImmutableClassDef(
                cd.getType(),
                cd.getAccessFlags(),
                cd.getSuperclass(),
                cd.getInterfaces(),
                null,
                cd.getAnnotations(),
                cd.getFields(),
                stripped);
    }

    private static Method replaceImpl(Method m, MethodImplementation impl) {
        return new ImmutableMethod(
                m.getDefiningClass(),
                m.getName(),
                m.getParameters(),
                m.getReturnType(),
                m.getAccessFlags(),
                m.getAnnotations(),
                m.getHiddenApiRestrictions(),
                impl);
    }

    private static ClassDef replaceMethods(ClassDef cd, List<Method> methods) {
        return new ImmutableClassDef(
                cd.getType(),
                cd.getAccessFlags(),
                cd.getSuperclass(),
                cd.getInterfaces(),
                cd.getSourceFile(),
                cd.getAnnotations(),
                cd.getFields(),
                methods);
    }

    private static MethodReference mref(String cls, String name, String ret, String... params) {
        return new ImmutableMethodReference(cls, name, Arrays.asList(params), ret);
    }

    private static boolean isMethodCall(Instruction insn, String cls, String name) {
        if (!(insn instanceof ReferenceInstruction)) {
            return false;
        }
        Reference ref = ((ReferenceInstruction) insn).getReference();
        if (!(ref instanceof MethodReference)) {
            return false;
        }
        MethodReference mr = (MethodReference) ref;
        return cls.equals(mr.getDefiningClass()) && name.equals(mr.getName());
    }

    private static boolean isFieldOp(Instruction insn, Opcode op, String cls, String name) {
        if (insn.getOpcode() != op || !(insn instanceof ReferenceInstruction)) {
            return false;
        }
        Reference ref = ((ReferenceInstruction) insn).getReference();
        if (!(ref instanceof FieldReference)) {
            return false;
        }
        FieldReference fr = (FieldReference) ref;
        return cls.equals(fr.getDefiningClass()) && name.equals(fr.getName());
    }

    private static boolean isConstString(Instruction insn, String value) {
        if ((insn.getOpcode() != Opcode.CONST_STRING && insn.getOpcode() != Opcode.CONST_STRING_JUMBO)
                || !(insn instanceof ReferenceInstruction)) {
            return false;
        }
        Reference ref = ((ReferenceInstruction) insn).getReference();
        return ref instanceof StringReference && value.equals(((StringReference) ref).getString());
    }

    private static boolean containsMethodCall(MethodImplementation mi, String cls, String name) {
        for (Instruction insn : mi.getInstructions()) {
            if (isMethodCall(insn, cls, name)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsString(MethodImplementation mi, String value) {
        for (Instruction insn : mi.getInstructions()) {
            if (isConstString(insn, value)) {
                return true;
            }
        }
        return false;
    }

    private static int findConstString(List<BuilderInstruction> insns, String value) throws IOException {
        for (int i = 0; i < insns.size(); i++) {
            if (isConstString(insns.get(i), value)) {
                return i;
            }
        }
        throw new IOException("const-string not found: " + value);
    }
}
