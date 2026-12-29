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

import java.io.DataInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;

/**
 * Clean-room on-device patcher CLI for Storage Isolation Zygisk v29.0.1 & Core Service v355.
 *
 * Exit codes:
 *   0  - Patched and verified successfully
 *   10 - Target file already patched (idempotent skip)
 *   2  - Input version / SHA-256 mismatch (unsupported or modified binary)
 *   3  - I/O or internal patcher error
 */
public final class Main {
    private static final int MAX_FILE_SIZE = 64 * 1024 * 1024;

    public static void main(String[] args) {
        try {
            if (args.length < 1) {
                usage();
                System.exit(3);
            }
            String cmd = args[0];
            int rc;
            if ("patch-so".equals(cmd) && args.length == 4) {
                rc = BinaryPatcher.patchZygiskSo(args[1], new File(args[2]), new File(args[3]));
            } else if ("patch-main-dex".equals(cmd) && args.length == 4) {
                rc = DexPatcher.patchMainDex(new File(args[1]), new File(args[2]), new File(args[3]));
            } else if ("patch-daemon".equals(cmd) && args.length == 4) {
                rc = BinaryPatcher.patchDaemon(new File(args[1]), new File(args[2]), new File(args[3]));
            } else {
                usage();
                rc = 3;
            }
            System.exit(rc);
        } catch (Throwable t) {
            System.err.println("ERROR: " + t.getMessage());
            t.printStackTrace(System.err);
            System.exit(3);
        }
    }

    private static void usage() {
        System.err.println("Usage:");
        System.err.println("  patch-so <abi> <inSo> <outSo>");
        System.err.println("  patch-main-dex <inMainDex> <compatMainDex> <outMainDex>");
        System.err.println("  patch-daemon <inDaemon> <compatServerDex> <outDaemon>");
    }

    static byte[] readAllBytes(File f) throws IOException {
        long flen = f.length();
        if (flen < 0 || flen > MAX_FILE_SIZE) {
            throw new IOException("File size out of range (" + flen + "): " + f.getPath());
        }
        byte[] data = new byte[(int) flen];
        try (DataInputStream in = new DataInputStream(new FileInputStream(f))) {
            in.readFully(data);
        }
        return data;
    }

    static void writeAllBytes(File f, byte[] data) throws IOException {
        File parent = f.getParentFile();
        if (parent != null && !parent.exists()) {
            parent.mkdirs();
        }
        try (FileOutputStream fos = new FileOutputStream(f)) {
            fos.write(data);
            fos.getFD().sync();
        }
    }
}
