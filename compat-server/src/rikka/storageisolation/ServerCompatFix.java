/*
 * SI_Fix - Compatibility & Reliability Fix for Storage Isolation v29.0.1
 * Copyright (C) 2026 yuuki324
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */
package rikka.storageisolation;

import android.content.pm.PackageInfo;
import android.os.Build;
import android.os.Binder;
import android.os.Parcel;
import android.system.Os;
import android.system.StructStat;
import android.util.Log;
import android.util.Pair;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import rikka.storageisolation.server.e;

/**
 * Clean-room compatibility, hardening, and event-driven mount recovery helper
 * merged into server-v355.dex on-device.
 */
public final class ServerCompatFix implements Runnable {
    // This Binder lives in the service process. Local dispatch preserves the kernel caller
    // identity, unlike proxying the transaction through system_server.
    private static final class Startup extends Binder {
        private final e service;

        Startup(e server) { service = server; }

        @Override
        protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) {
            if (code != 10000 && code != 10002 && code != 10005) return false;
            if (code != 10000 && (reply == null || (flags & FLAG_ONEWAY) != 0)) return false;
            if (!i0.\u6ca1\u6536\u732b\u62b1\u6795.contains(Binder.getCallingUid())) return false;
            return service.onTransact(code, data, reply, flags);
        }
    }

    public static void writeRegistration(Parcel data, e service) {
        data.writeStrongBinder(service);
        data.writeStrongBinder(new Startup(service));
    }

    // Event-driven MediaProvider-restart mount recovery (zero kprobe, zero polling)
    private static final Object L = new Object();
    private static final HashMap<Integer, String> D = new HashMap<>();

    private final e s;
    private final int u;
    private final String p;

    private ServerCompatFix(e server, int userId, String prevDev) {
        s = server;
        u = userId;
        p = prevDev;
    }

    public static List<?> getInstalledList(Object pm, String methodName, long flags, int userId) {
        try {
            Class<?> c = pm.getClass();
            Object slice = Build.VERSION.SDK_INT >= 33
                    ? c.getMethod(methodName, long.class, int.class).invoke(pm, flags, userId)
                    : c.getMethod(methodName, int.class, int.class).invoke(pm, (int) flags, userId);
            Object rows = slice == null ? null : slice.getClass().getMethod("getList").invoke(slice);
            return rows instanceof List ? (List<?>) rows : Collections.emptyList();
        } catch (Throwable th) {
            Log.w("PackageManagerApisWrapper", methodName, th);
            return Collections.emptyList();
        }
    }

    public static boolean canInsertFileMonitor(int callingUid, String pkg) {
        if (callingUid == 0 || callingUid == 1000) return true;
        try {
            return (Build.VERSION.SDK_INT < 30
                    || i0.\u6ca1\u6536\u732b\u62b1\u6795.contains(callingUid)
                    || v2.\u574f\u8036() == callingUid % 100000
                    || v2.\u7830\u7830\u7830() == callingUid % 100000)
                    && v2.\u55e1\u55e1\u55e1(callingUid, false).contains(pkg);
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    // Selected photos belong to the platform picker. A declaration only affects app
    // classification, never the user's selection, permission state or AppOps.
    public static byte adjustStoragePermFlags(byte flags, PackageInfo pi) {
        if (Build.VERSION.SDK_INT >= 34 && pi != null && pi.requestedPermissions != null
                && in(pi.requestedPermissions, "android.permission.READ_MEDIA_VISUAL_USER_SELECTED")) {
            return (byte) (flags | 3);
        }
        return flags;
    }

    public static void onMediaProviderStarted(e server, int mediaUid) {
        if (Build.VERSION.SDK_INT < 30 || server == null || server.\u545c\u545c\u545c != 0) {
            return;
        }
        int userId = mediaUid / 100000;
        Integer userKey = Integer.valueOf(userId);
        String prevDev;
        synchronized (L) {
            prevDev = D.get(userKey);
            if (prevDev == null) prevDev = "";
            if ("*".equals(prevDev) || "**".equals(prevDev)) {
                D.put(userKey, "**");
                return;
            }
            D.put(userKey, "*");
        }
        try {
            e.\u7259\u818f\u56de\u6536.execute(new ServerCompatFix(server, userId, prevDev));
        } catch (Throwable th) {
            synchronized (L) {
                D.put(userKey, prevDev);
            }
        }
    }

    @Override
    public void run() {
        String prev = p;
        Integer uk = Integer.valueOf(u);
        for (;;) {
            prev = once(prev);
            synchronized (L) {
                if ("**".equals(D.get(uk))) {
                    D.put(uk, "*");
                    continue;
                }
                D.put(uk, prev);
                return;
            }
        }
    }

    private String once(String prevDev) {
        String fusePath = "/mnt/user/" + u + "/emulated/" + u;
        String finalDev = prevDev;
        try {
            File fuseDir = new File(fusePath);
            // Allow the new FUSE mount to appear, including the first event after a service restart.
            Thread.sleep(500L);
            String newDev = sd(fusePath);
            for (int i = 0; i < 12; i++) {
                if (newDev != null && !newDev.isEmpty() && !newDev.equals(prevDev) && fuseDir.canRead()) {
                    break;
                }
                Thread.sleep(250L);
                newDev = sd(fusePath);
            }
            if (newDev == null || newDev.isEmpty() || !fuseDir.canRead()) {
                return finalDev;
            }
            finalDev = newDev;

            HashSet<Integer> uids = new HashSet<>();
            synchronized (i0.\u6ca1\u6536\u732b\u62b1\u6795) {
                for (Integer x : i0.\u6ca1\u6536\u732b\u62b1\u6795) {
                    if (x != null && (x.intValue() / 100000) == u) {
                        uids.add(x);
                    }
                }
            }
            File[] procs = uids.isEmpty() ? null : new File("/proc").listFiles();
            if (procs == null) {
                return finalDev;
            }
            for (File f : procs) {
                String name = f.getName();
                int pid = 0;
                for (int i = 0; i < name.length(); i++) {
                    char c = name.charAt(i);
                    if (c < '0' || c > '9') {
                        pid = -1;
                        break;
                    }
                    pid = pid * 10 + (c - '0');
                }
                if (pid <= 1) continue;

                int uid = ru(pid);
                if (uid < 0 || (uid % 100000) >= 90000 || !uids.contains(Integer.valueOf(uid))) continue;
                h0 cfg = i0.\u8868\u4ee5\u4e3a\u9171\u5c31\u8d62\u5566.get(Integer.valueOf(uid));
                if (cfg == null) continue;
                if ((cfg.\u8896\u5b50\u5c55\u5f00 == null || cfg.\u8896\u5b50\u5c55\u5f00.isEmpty())
                        && (cfg.\u55e1\u55e1\u55e1 == null || cfg.\u55e1\u55e1\u55e1.isEmpty())
                        && (cfg.\u53ea\u662f\u8def\u8fc7\u7684\u9b54\u6cd5\u5c11\u5973 == null
                            || cfg.\u53ea\u662f\u8def\u8fc7\u7684\u9b54\u6cd5\u5c11\u5973.isEmpty())) continue;

                long inode = processInode(pid);
                if (inode < 0) continue;
                int flags = cfg.\u574f\u8036 | (!s.\u5192\u6ce1\u6ce1 ? 1024 : 0) | (s.\u6ca1\u6709\u94b1\u94b1 ? 8192 : 0);
                // No per-PID success cache. Recheck actual mount state, even on the same device.
                for (int attempt = 0; attempt < 2; attempt++) {
                    if (!nm(pid, u, fusePath, newDev, cfg)) break;
                    if (processInode(pid) != inode || ru(pid) != uid || !newDev.equals(sd(fusePath))
                            || i0.\u8868\u4ee5\u4e3a\u9171\u5c31\u8d62\u5566.get(uid) != cfg) break;
                    int rc = l0.\u6ca1\u6536\u732b\u62b1\u6795(
                            s.\u6ca1\u6536\u732b\u62b1\u6795,
                            pid, uid, cfg.\u540e\u65b9\u9c7c\u96f7\u63a5\u8fd1, flags, cfg.\u597d\u997f\u5440,
                            cfg.\u8896\u5b50\u5c55\u5f00, cfg.\u55e1\u55e1\u55e1, cfg.\u53ea\u662f\u8def\u8fc7\u7684\u9b54\u6cd5\u5c11\u5973);
                    if (rc == 0 && !nm(pid, u, fusePath, newDev, cfg)) break;
                    Log.w("StorageRedirect", "remount incomplete pid=" + pid + " rc=" + rc);
                    if (attempt == 0) Thread.sleep(250L);
                }
            }
        } catch (Throwable th) {
            Log.w("StorageRedirect", "remount", th);
        }
        return finalDev;
    }

    private static boolean nm(int pid, int userId, String fusePath, String newDev, h0 cfg) {
        String rootMp = "/storage/emulated/" + userId;
        String subPrefix = rootMp + "/";
        boolean hasRoot = false;
        HashMap<String, String> devs = new HashMap<>();
        BufferedReader br = null;
        try {
            br = new BufferedReader(new FileReader("/proc/" + pid + "/mountinfo"));
            String line;
            while ((line = br.readLine()) != null) {
                int s1 = line.indexOf(' ');
                int s2 = s1 < 0 ? -1 : line.indexOf(' ', s1 + 1);
                int s3 = s2 < 0 ? -1 : line.indexOf(' ', s2 + 1);
                int s4 = s3 < 0 ? -1 : line.indexOf(' ', s3 + 1);
                int s5 = s4 < 0 ? -1 : line.indexOf(' ', s4 + 1);
                if (s5 < 0) continue;
                String dev = line.substring(s2 + 1, s3);
                String root = line.substring(s3 + 1, s4).replace("\\040", " ");
                String mp = line.substring(s4 + 1, s5).replace("\\040", " ");
                if (mp.equals(rootMp)) {
                    String path = relative(cfg.\u597d\u997f\u5440);
                    hasRoot = !path.isEmpty() && root.endsWith("/" + path);
                } else if (mp.startsWith(subPrefix)) {
                    devs.put(mp.toLowerCase(Locale.ENGLISH), dev);
                }
            }
        } catch (Throwable ignored) {
            return false;
        } finally {
            if (br != null) {
                try { br.close(); } catch (Throwable ignored) {}
            }
        }
        if (!hasRoot) {
            Log.w("StorageRedirect", "Unverified isolation root for pid=" + pid);
            return false;
        }
        if (cfg.\u8896\u5b50\u5c55\u5f00 != null) {
            for (String d : cfg.\u8896\u5b50\u5c55\u5f00) {
                if (st(fusePath, subPrefix, newDev, devs, d, d)) return true;
            }
        }
        if (cfg.\u55e1\u55e1\u55e1 != null) {
            for (Pair<String, String> pair : cfg.\u55e1\u55e1\u55e1) {
                if (pair != null && st(fusePath, subPrefix, newDev, devs, pair.first, pair.second)) return true;
            }
        }
        if (cfg.\u53ea\u662f\u8def\u8fc7\u7684\u9b54\u6cd5\u5c11\u5973 != null && t.\u8868\u4ee5\u4e3a\u9171\u5c31\u8d62\u5566()) {
            for (Pair<String, String> pair : cfg.\u53ea\u662f\u8def\u8fc7\u7684\u9b54\u6cd5\u5c11\u5973) {
                if (pair != null && st(fusePath, subPrefix, newDev, devs, pair.second, pair.first)) return true;
            }
        }
        return false;
    }

    private static long processInode(int pid) {
        try {
            return Os.stat("/proc/" + pid).st_ino;
        } catch (Exception e) {
            return -1;
        }
    }

    private static String relative(String path) {
        if (path == null) return "";
        int a = 0, b = path.length();
        while (a < b && path.charAt(a) == '/') a++;
        while (b > a && path.charAt(b - 1) == '/') b--;
        return path.substring(a, b);
    }

    private static boolean st(
            String fusePath, String subPrefix, String newDev, HashMap<String, String> devs, String src, String dst) {
        String s = relative(src), d = relative(dst);
        if (s.isEmpty() || d.isEmpty()) return false;
        return new File(fusePath + "/" + s).exists()
                && !newDev.equals(devs.get((subPrefix + d).toLowerCase(Locale.ENGLISH)));
    }

    private static String sd(String path) {
        try {
            long d = Os.stat(path).st_dev;
            return (((d >>> 8) & 0xfffL) | ((d >>> 32) & 0xfffff000L)) + ":" + ((d & 0xffL) | ((d >>> 12) & 0xffffff00L));
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static int ru(int pid) {
        BufferedReader br = null;
        try {
            br = new BufferedReader(new FileReader("/proc/" + pid + "/status"));
            String line;
            while ((line = br.readLine()) != null) {
                if (line.startsWith("Uid:")) {
                    int idx = 4;
                    int len = line.length();
                    while (idx < len && line.charAt(idx) <= ' ') idx++;
                    int end = idx;
                    while (end < len && line.charAt(end) >= '0' && line.charAt(end) <= '9') end++;
                    return end > idx ? Integer.parseInt(line.substring(idx, end)) : -1;
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (br != null) {
                try { br.close(); } catch (Throwable ignored) {}
            }
        }
        return -1;
    }

    private static boolean in(String[] arr, String target) {
        for (String s : arr) {
            if (target.equals(s)) return true;
        }
        return false;
    }
}
