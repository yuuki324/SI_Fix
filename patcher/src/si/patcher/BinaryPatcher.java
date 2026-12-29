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

import java.io.File;
import java.io.IOException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/**
 * Clean-room SHA-256 verified surgical byte patcher for Zygisk v29.0.1 native
 * libraries (all 4 ABIs) and arm64 Core Service v355 daemon.
 */
final class BinaryPatcher {
    static final int DAEMON_DEX_OFFSET = 0x9CBC;
    static final int DAEMON_DEX_MAX_LEN = 0x50F00;
    static final String DAEMON_ORIG_SHA256 =
            "ce07241dfd81e4e3617256574af65117c44d7966d24892623176397e2b9db206";

    private static final class ByteEdit {
        final int offset;
        final byte[] expectedOld;
        final byte[] replacement;

        ByteEdit(int offset, String oldHex, String newHex) {
            this.offset = offset;
            this.expectedOld = fromHex(oldHex);
            this.replacement = fromHex(newHex);
            if (this.expectedOld.length != this.replacement.length) {
                throw new IllegalArgumentException("Patch length mismatch at 0x" + Integer.toHexString(offset));
            }
        }
    }

    private static final class SoSpec {
        final String origSha256;
        final ByteEdit[] edits;

        SoSpec(String origSha256, ByteEdit... edits) {
            this.origSha256 = origSha256;
            this.edits = edits;
        }
    }

    // Bug #2 fix (Android 16+ ColorOS Zygisk companion 100% CPU spin on EOF/unknown action)
    private static final Map<String, SoSpec> SO_SPECS = new HashMap<>();

    static {
        SO_SPECS.put("arm64-v8a", new SoSpec(
                "5b904241f9a4e226e0ec53b40599945845c9db5044672ad9c56d7c6301239fee",
                new ByteEdit(0xA6C4, "2901881a", "29d1881a"),
                new ByteEdit(0xA678, "a8999c528843a572", "c8e884528892bc72")));
        SO_SPECS.put("armeabi-v7a", new SoSpec(
                "3dc3a70cc2cfdf2dd5170d448db509c670ac64664a23f9f06ce89230b2a1e291",
                new ByteEdit(0x7E3C, "04bf", "dcbf"),
                new ByteEdit(0x7FA6, "46f6e640cff2c270", "40f6b960cbf29150")));
        SO_SPECS.put("x86", new SoSpec(
                "0a94c81ba1a20ba4eeddc344c517f2e3eaffd0cb952cb4bcf957772b32870dc0",
                new ByteEdit(0x9DD6, "0f44c1", "0f4ec1"),
                new ByteEdit(0x9728, "b8a2b6bf6a", "b81b0d7e7b")));
        SO_SPECS.put("x86_64", new SoSpec(
                "32b8c6c23c8d634e8325373fd75401fb4627ccc5b0defa4381f93f35d902b30c",
                new ByteEdit(0xB317, "0f44c1", "0f4ec1"),
                new ByteEdit(0xB4D7, "b813e7945d", "b89d645719")));
    }

    // Bug #1 (mount propagation / lowerfs redirect / post-bind MS_PRIVATE) + .nomedia FD/mode fix
    private static final ByteEdit[] DAEMON_CODE_EDITS = new ByteEdit[]{
            new ByteEdit(0x8B04, "0301a072", "8300a072"),
            new ByteEdit(0x7054,
                    "880a0037e42340b9c3fffff0e00b409163d00c91f8060094fa031f2ab5008052",
                    "54000014e10313aa03008852a9060094c0050014e025f837110900942a010014"),
            new ByteEdit(0x71B4,
                    "c2fffff0e00b4091e30f4091420c3091",
                    "e32340b9e2ffff90e00b409142840891"),
            new ByteEdit(0x71C8,
                    "63000391010082525ff7ff97",
                    "0100825260f7ff971f2003d5"),
            new ByteEdit(0x750C, "a13d8052", "81348052"),
            new ByteEdit(0x7514, "80000035", "d5feff17"),
            new ByteEdit(0x86C0, "03008252", "03008a52"),
            new ByteEdit(0x86E0, "21040054", "c14bff54"),
    };

    private BinaryPatcher() {
    }

    static int patchZygiskSo(String abi, File inFile, File outFile) throws Exception {
        SoSpec spec = SO_SPECS.get(abi);
        if (spec == null) {
            System.err.println("Unsupported ABI: " + abi);
            return 2;
        }
        byte[] data = Main.readAllBytes(inFile);
        if (allMatchReplacement(data, spec.edits)) {
            return 10; // Already patched
        }
        String sha = sha256Hex(data);
        if (!spec.origSha256.equals(sha)) {
            System.err.println("SHA-256 mismatch for " + abi + ": actual=" + sha + ", expected=" + spec.origSha256);
            return 2;
        }
        applyEdits(data, spec.edits);
        Main.writeAllBytes(outFile, data);
        return 0;
    }

    static int patchDaemon(File inDaemon, File compatServerDex, File outDaemon) throws Exception {
        byte[] data = Main.readAllBytes(inDaemon);
        if (data.length < DAEMON_DEX_OFFSET + DAEMON_DEX_MAX_LEN) {
            System.err.println("Unexpected daemon size: " + data.length);
            return 2;
        }
        if (allMatchReplacement(data, DAEMON_CODE_EDITS)) {
            int curDexLen = readEmbeddedDexLength(data);
            if (curDexLen > 0 && curDexLen <= DAEMON_DEX_MAX_LEN) {
                byte[] curDex = xorDex(Arrays.copyOfRange(data, DAEMON_DEX_OFFSET, DAEMON_DEX_OFFSET + curDexLen));
                if (DexPatcher.hasClass(curDex, "Lrikka/storageisolation/ServerCompatFix;")) {
                    return DexPatcher.hasMethod(curDex, "Lrikka/storageisolation/ServerCompatFix;", "onMediaProviderStarted") ? 10 : 11;
                }
            }
        }
        String sha = sha256Hex(data);
        if (!DAEMON_ORIG_SHA256.equals(sha)) {
            System.err.println("SHA-256 mismatch for daemon-v355: actual=" + sha + ", expected=" + DAEMON_ORIG_SHA256);
            return 2;
        }

        // 1. Extract, un-XOR, and patch embedded server-v355.dex in-memory
        byte[] origServerDex = xorDex(Arrays.copyOfRange(data, DAEMON_DEX_OFFSET, DAEMON_DEX_OFFSET + DAEMON_DEX_MAX_LEN));
        byte[] patchedServerDex = DexPatcher.patchServerDex(origServerDex, compatServerDex);
        if (patchedServerDex == null) {
            return 2;
        }
        int dexLen = patchedServerDex.length;
        if (dexLen <= 0 || dexLen > DAEMON_DEX_MAX_LEN) {
            throw new IOException("Patched server-v355.dex size out of range: " + dexLen);
        }

        // 2. Apply fixed ARM64 code patches
        applyEdits(data, DAEMON_CODE_EDITS);

        // 3. Patch embedded DEX length immediates at 0x58bc/0x58d4 (w12) and 0x5908/0x5910 (w2)
        int lo16 = dexLen & 0xFFFF;
        int hi16 = (dexLen >>> 16) & 0xFFFF;
        ByteEdit[] lenEdits = new ByteEdit[]{
                new ByteEdit(0x58BC, "0ce08152", encMovzW(12, lo16)),
                new ByteEdit(0x58D4, "ac00a072", encMovkW16(12, hi16)),
                new ByteEdit(0x5908, "02e08152", encMovzW(2, lo16)),
                new ByteEdit(0x5910, "a200a072", encMovkW16(2, hi16)),
        };
        applyEdits(data, lenEdits);

        // 4. Re-XOR patched server-v355.dex into 0x9cbc and zero-pad remainder
        byte[] encoded = xorDex(patchedServerDex);
        System.arraycopy(encoded, 0, data, DAEMON_DEX_OFFSET, encoded.length);
        if (encoded.length < DAEMON_DEX_MAX_LEN) {
            Arrays.fill(data, DAEMON_DEX_OFFSET + encoded.length, DAEMON_DEX_OFFSET + DAEMON_DEX_MAX_LEN, (byte) 0);
        }

        // 5. Round-trip verify embedded DEX extraction
        byte[] verifyDex = xorDex(Arrays.copyOfRange(data, DAEMON_DEX_OFFSET, DAEMON_DEX_OFFSET + dexLen));
        if (!Arrays.equals(verifyDex, patchedServerDex)) {
            throw new IOException("Round-trip XOR verification failed");
        }

        Main.writeAllBytes(outDaemon, data);
        return 0;
    }

    private static int readEmbeddedDexLength(byte[] data) {
        int insLo = readU32LE(data, 0x58BC);
        int insHi = readU32LE(data, 0x58D4);
        int lo16 = (insLo >>> 5) & 0xFFFF;
        int hi16 = (insHi >>> 5) & 0xFFFF;
        return (hi16 << 16) | lo16;
    }

    private static int readU32LE(byte[] b, int off) {
        return (b[off] & 0xFF)
                | ((b[off + 1] & 0xFF) << 8)
                | ((b[off + 2] & 0xFF) << 16)
                | ((b[off + 3] & 0xFF) << 24);
    }

    private static String encMovzW(int rd, int imm16) {
        int ins = 0x52800000 | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F);
        return toHexLE32(ins);
    }

    private static String encMovkW16(int rd, int imm16) {
        int ins = 0x72800000 | (1 << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F);
        return toHexLE32(ins);
    }

    private static String toHexLE32(int v) {
        return toHex(new byte[]{
                (byte) (v & 0xFF),
                (byte) ((v >>> 8) & 0xFF),
                (byte) ((v >>> 16) & 0xFF),
                (byte) ((v >>> 24) & 0xFF),
        });
    }

    private static boolean allMatchReplacement(byte[] data, ByteEdit[] edits) {
        for (ByteEdit e : edits) {
            if (e.offset < 0 || e.offset + e.replacement.length > data.length) {
                return false;
            }
            for (int i = 0; i < e.replacement.length; i++) {
                if (data[e.offset + i] != e.replacement[i]) {
                    return false;
                }
            }
        }
        return true;
    }

    private static void applyEdits(byte[] data, ByteEdit[] edits) throws IOException {
        for (ByteEdit e : edits) {
            if (e.offset < 0 || e.offset + e.expectedOld.length > data.length) {
                throw new IOException("Patch offset out of bounds: 0x" + Integer.toHexString(e.offset));
            }
            for (int i = 0; i < e.expectedOld.length; i++) {
                if (data[e.offset + i] != e.expectedOld[i]) {
                    throw new IOException("Unexpected original bytes at 0x" + Integer.toHexString(e.offset));
                }
            }
        }
        for (ByteEdit e : edits) {
            System.arraycopy(e.replacement, 0, data, e.offset, e.replacement.length);
        }
    }

    static byte[] xorDex(byte[] raw) {
        byte[] out = new byte[raw.length];
        for (int i = 0; i < raw.length; i++) {
            int key = ((2 * i) - (i / 33) * 33) & 0xFF;
            out[i] = (byte) ((raw[i] & 0xFF) ^ key);
        }
        return out;
    }

    static String sha256Hex(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return toHex(md.digest(data));
    }

    static String toHex(byte[] b) {
        char[] hex = "0123456789abcdef".toCharArray();
        char[] out = new char[b.length * 2];
        for (int i = 0; i < b.length; i++) {
            int v = b[i] & 0xFF;
            out[i * 2] = hex[v >>> 4];
            out[i * 2 + 1] = hex[v & 0x0F];
        }
        return new String(out);
    }

    static byte[] fromHex(String s) {
        if ((s.length() & 1) != 0) {
            throw new IllegalArgumentException("Odd hex length: " + s.length());
        }
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(s.charAt(i * 2), 16);
            int lo = Character.digit(s.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex char");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }
}
