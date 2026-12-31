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

import android.content.AttributionSource;
import android.content.ContentProviderNative;
import android.content.ContentProviderOperation;
import android.content.ContentValues;
import android.content.Context;
import android.content.IContentProvider;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;
import android.content.res.AssetFileDescriptor;
import android.database.Cursor;
import android.net.Uri;
import android.os.Binder;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.os.RemoteException;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;
import android.text.TextUtils;
import android.util.Log;
import android.util.Pair;
import java.io.Closeable;
import java.io.FileDescriptor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Clean-room compatibility, hardening, and Provider Guard helper merged into main.dex on-device.
 */
public final class CompatFix {
    private static final int TX_OPEN_FILE = 14;
    private static final int TX_OPEN_ASSET_FILE = 15;
    private static final int TX_APPLY_BATCH = 20;
    private static final int TX_OPEN_TYPED_ASSET_FILE = 23;

    private static volatile boolean sVoldTxInitialized = false;
    private static int sTxRemountAppStorageDirs = -1;
    private static int sTxUnmountAppStorageDirs = -1;

    private static volatile Class<?> sCachedServiceMetaClass;
    private static volatile Field sCachedServiceField;

    private static volatile Class<?> sCachedPmClassPkg;
    private static volatile Method sCachedPmMethodPkg;
    private static volatile Class<?> sCachedPmClassApp;
    private static volatile Method sCachedPmMethodApp;
    private static volatile Class<?> sCachedSliceClass;
    private static volatile Method sCachedSliceGetList;

    private static volatile boolean sCpoFieldsResolved = false;
    private static Field sCpoValuesField;
    private static Field sCpoValuesBackRefField;
    private static volatile String sSelfPackageName;

    private static final Object sServiceBinderLock = new Object();
    private static IBinder sCurrentServiceBinder;
    private static IBinder.DeathRecipient sCurrentServiceDeath;
    private static volatile int sServiceGeneration = 0;

    private static volatile int sMediaAppId = -1;
    private static volatile int sDownloadsAppId = -1;

    private static volatile Class<?> sCachedAuthPmClass;
    private static volatile Method sMethodResolveProvider;
    private static volatile Method sMethodGetPackagesForUid;
    private static volatile Method sMethodCheckUidPerm;
    private static volatile Method sMethodCheckPerm;

    private static final String[] EMPTY_STRINGS = new String[0];
    private static final int INIT_ACTION2_BUDGET = 2;
    private static final int INIT_BUDGET_CAPACITY = 512;
    private static final int ISOLATED_PRUNE_THRESHOLD = 128;

    /**
     * Zero-privilege Binder returned to unisolated apps during Zygisk postAppSpecialize (API 30+).
     * Answers requestCheckProcess (tx 10005 / 10002) instantaneously with String[0] without waking
     * daemon, and rejects every other transaction (including INTERFACE_TRANSACTION) so neither the
     * real IService handle nor its descriptor is ever exposed to unisolated apps.
     */
    private static final Binder sNoopServiceStub = new Binder() {
        @Override
        protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) throws RemoteException {
            if ((code == 10005 || code == 10002) && data != null) {
                try {
                    data.enforceInterface("moe.shizuku.redirectstorage.IService");
                } catch (Throwable ignored) {
                    return false;
                }
                if (reply != null) {
                    reply.writeNoException();
                    reply.writeStringArray(EMPTY_STRINGS);
                }
                return true;
            }
            return false;
        }
    };

    private static final ThreadLocal<IBinder> sPendingAction2Binder = new ThreadLocal<>();
    private static final ThreadLocal<byte[]> sProcStatBuf = new ThreadLocal<byte[]>() {
        @Override
        protected byte[] initialValue() {
            return new byte[512];
        }
    };

    private static final class ProcBudget {
        int uid;
        long startTime;
        int generation;
        int count;
    }

    private static final Map<Integer, ProcBudget> sInitBudgetMap =
            new LinkedHashMap<Integer, ProcBudget>(64, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<Integer, ProcBudget> eldest) {
                    return size() > INIT_BUDGET_CAPACITY;
                }
            };

    // Separate map for isolated UIDs (a1.a) so LRU churn from unisolated processes cannot evict
    // an active isolated app's exhausted budget and let it re-acquire realService (a1.c).
    // Dead PIDs are pruned lazily (amortized O(1)) via Os.lstat("/proc/<pid>") when size grows.
    private static final Map<Integer, ProcBudget> sIsolatedBudgetMap = new HashMap<>();
    private static int sNextIsolatedPruneSize = ISOLATED_PRUNE_THRESHOLD;

    private CompatFix() {
    }

    public static void initHiddenApiBypass() {
        if (Build.VERSION.SDK_INT >= 28) {
            try {
                f0.b("L");
            } catch (Throwable th) {
                Log.w("SRSystemServer", "HiddenApiBypass failed", th);
            }
        }
    }

    /**
     * Least-privilege, zero-latency gate for IActivityManager custom tx 1600082770 ("__SR").
     *
     * 1. Root (uid 0): allowed for all actions (management/daemon IPC).
     * 2. Privileged callers (system, MediaProvider, DownloadProvider, Manager apps, or holders of
     *    MANAGER / GET_CONFIGURATION permission) and legacy API < 30: receive real IService (a1.c)
     *    on action == 2.
     * 3. All other processes on API 30+: Zygisk libstorage-isolation.so calls action == 2 exactly
     *    twice during postAppSpecialize BEFORE any app code runs (readiness probe + tx 10005).
     *    We grant a strict 2-call budget per unique process incarnation (pid, uid, /proc/pid/stat
     *    starttime, service generation):
     *      - Isolated UIDs (in a1.a): receive real IService so daemon bind-mounts their namespace.
     *      - Unisolated UIDs: receive sNoopServiceStub (instant String[0], zero daemon wake-up,
     *        zero IService handle leak).
     *    Once the 2-call postAppSpecialize budget is spent, any subsequent probe from app code
     *    returns false BEFORE reading the Parcel or calling enforceInterface() (indistinguishable
     *    from an unknown stock AOSP transaction).
     */
    public static boolean preCheckSrBinder(Parcel data) {
        sPendingAction2Binder.remove();
        if (data == null) {
            return false;
        }
        int callingUid = Binder.getCallingUid();
        int pos = data.dataPosition();
        if (callingUid == 0) {
            try {
                data.enforceInterface("android.app.IActivityManager");
                int action = data.readInt();
                data.setDataPosition(pos);
                if (action == 2) {
                    IBinder svc = a1.c;
                    if (!a1.b.get() || svc == null) {
                        return false;
                    }
                    sPendingAction2Binder.set(svc);
                    return true;
                }
                return true;
            } catch (Throwable ignored) {
                data.setDataPosition(pos);
                return false;
            }
        }

        IBinder realService = a1.c;
        if (!a1.b.get() || realService == null) {
            return false;
        }

        // O(1) zero-IPC privileged fast paths: legacy API < 30, system_server, cached Media/DownloadProvider
        int appId = (callingUid >= 0) ? (callingUid % 100000) : -1;
        if (Build.VERSION.SDK_INT < 30
                || callingUid == 1000
                || (appId >= 10000 && (appId == sMediaAppId || appId == sDownloadsAppId))) {
            if (!isAction2Parcel(data, pos)) {
                return false;
            }
            sPendingAction2Binder.set(realService);
            return true;
        }

        int callingPid = Binder.getCallingPid();
        long startTime = readProcStartTime(callingPid);
        int gen = sServiceGeneration;
        boolean isolated = a1.a != null && a1.a.contains(Integer.valueOf(callingUid));
        // Always enforce the 2-call budget for isolated UIDs even if /proc/<pid>/stat is unreadable
        // (startTime == -1L) so realService (a1.c) can never fail open. For unisolated UIDs (which
        // only ever receive sNoopServiceStub), enforce the budget whenever startTime >= 0L to avoid
        // PID-reuse collisions on hardened kernels where /proc/<pid>/stat is unreadable.
        boolean enforceBudget = isolated || startTime >= 0L;
        int prevCount = enforceBudget
                ? getInitBudgetCount(callingPid, callingUid, startTime, gen, isolated)
                : 0;

        if (prevCount >= INIT_ACTION2_BUDGET) {
            // Budget exhausted: skip getPackagesForUid & package loops; only allow if the UID
            // currently holds a privileged Storage Isolation permission (supports dynamic runtime
            // grant of GET_CONFIGURATION without reopening package-lookup overhead to spam probes).
            if (appId >= 10000 && appId < 90000 && hasUidPermissionFast(callingUid)) {
                if (!isAction2Parcel(data, pos)) {
                    return false;
                }
                sPendingAction2Binder.set(realService);
                return true;
            }
            return false;
        }

        // First call for this process incarnation (prevCount == 0): run full privileged caller check.
        // On Call #2 inside postAppSpecialize (prevCount == 1, ~0.1ms later), the process was already
        // verified non-privileged in Call #1 and app code has not started yet, so skip PMS lookup.
        if (prevCount == 0 && isPrivilegedAction2Caller(callingUid)) {
            if (!isAction2Parcel(data, pos)) {
                return false;
            }
            sPendingAction2Binder.set(realService);
            return true;
        }

        if (!isAction2Parcel(data, pos)) {
            // Burn 1 budget unit on malformed / non-action-2 probes.
            if (enforceBudget) {
                consumeInitBudget(callingPid, callingUid, startTime, gen, isolated);
            }
            return false;
        }
        if (enforceBudget && !consumeInitBudget(callingPid, callingUid, startTime, gen, isolated)) {
            return false;
        }

        sPendingAction2Binder.set(isolated ? realService : sNoopServiceStub);
        return true;
    }

    /**
     * Hooked into a1.a() action == 2 right before reply.writeStrongBinder(...).
     * Returns the per-caller Binder resolved by preCheckSrBinder() (real IService for
     * privileged/isolated callers, or sNoopServiceStub for unisolated apps).
     */
    public static IBinder getAction2ServiceBinder() {
        IBinder resolved = sPendingAction2Binder.get();
        sPendingAction2Binder.remove();
        if (resolved != null) {
            return resolved;
        }
        int callingUid = Binder.getCallingUid();
        if (callingUid == 0
                || Build.VERSION.SDK_INT < 30
                || isPrivilegedAction2Caller(callingUid)
                || (a1.a != null && a1.a.contains(Integer.valueOf(callingUid)))) {
            return a1.c;
        }
        return sNoopServiceStub;
    }

    private static boolean isAction2Parcel(Parcel data, int pos) {
        try {
            data.enforceInterface("android.app.IActivityManager");
            int action = data.readInt();
            data.setDataPosition(pos);
            return action == 2;
        } catch (Throwable ignored) {
            data.setDataPosition(pos);
            return false;
        }
    }

    static boolean isInitBudgetExhausted(int pid, int uid, long startTime, int gen) {
        boolean isolated = a1.a != null && a1.a.contains(Integer.valueOf(uid));
        return getInitBudgetCount(pid, uid, startTime, gen, isolated) >= INIT_ACTION2_BUDGET;
    }

    private static int getInitBudgetCount(int pid, int uid, long startTime, int gen, boolean isolated) {
        synchronized (sInitBudgetMap) {
            Map<Integer, ProcBudget> map = isolated ? sIsolatedBudgetMap : sInitBudgetMap;
            ProcBudget b = map.get(Integer.valueOf(pid));
            if (b != null
                    && b.uid == uid
                    && b.startTime == startTime
                    && b.generation == gen) {
                return b.count;
            }
            return 0;
        }
    }

    static boolean consumeInitBudget(int pid, int uid, long startTime, int gen) {
        boolean isolated = a1.a != null && a1.a.contains(Integer.valueOf(uid));
        return consumeInitBudget(pid, uid, startTime, gen, isolated);
    }

    private static boolean consumeInitBudget(int pid, int uid, long startTime, int gen, boolean isolated) {
        synchronized (sInitBudgetMap) {
            Map<Integer, ProcBudget> map = isolated ? sIsolatedBudgetMap : sInitBudgetMap;
            Integer key = Integer.valueOf(pid);
            ProcBudget b = map.get(key);
            if (b != null && b.uid == uid && b.startTime == startTime && b.generation == gen) {
                if (b.count >= INIT_ACTION2_BUDGET) {
                    return false;
                }
                b.count++;
                return true;
            }
            if (isolated && sIsolatedBudgetMap.size() >= sNextIsolatedPruneSize) {
                pruneDeadIsolatedPidsLocked();
                sNextIsolatedPruneSize = Math.max(ISOLATED_PRUNE_THRESHOLD, sIsolatedBudgetMap.size() * 2);
            }
            ProcBudget fresh = new ProcBudget();
            fresh.uid = uid;
            fresh.startTime = startTime;
            fresh.generation = gen;
            fresh.count = 1;
            map.put(key, fresh);
            return true;
        }
    }

    private static void pruneDeadIsolatedPidsLocked() {
        Iterator<Map.Entry<Integer, ProcBudget>> it = sIsolatedBudgetMap.entrySet().iterator();
        while (it.hasNext()) {
            int pid = it.next().getKey().intValue();
            if (isPidDefinitelyDead(pid)) {
                it.remove();
            }
        }
    }

    static boolean isPidDefinitelyDead(int pid) {
        if (pid <= 0) {
            return true;
        }
        try {
            Os.lstat("/proc/" + pid);
            return false;
        } catch (ErrnoException e) {
            return e.errno == OsConstants.ENOENT;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static int getIsolatedBudgetSize() {
        synchronized (sInitBudgetMap) {
            return sIsolatedBudgetMap.size();
        }
    }

    static void clearInitBudget() {
        synchronized (sInitBudgetMap) {
            sInitBudgetMap.clear();
            sIsolatedBudgetMap.clear();
            sNextIsolatedPruneSize = ISOLATED_PRUNE_THRESHOLD;
        }
    }

    private static long readProcStartTime(int pid) {
        if (pid <= 0) {
            return -1L;
        }
        FileDescriptor fd = null;
        try {
            fd = Os.open("/proc/" + pid + "/stat", OsConstants.O_RDONLY, 0);
            byte[] buf = sProcStatBuf.get();
            int total = 0;
            int n;
            while (total < buf.length && (n = Os.read(fd, buf, total, buf.length - total)) > 0) {
                total += n;
                // Only early-return once the trailing space after field 22 has been read,
                // avoiding truncated starttime values on short reads.
                long parsed = parseProcStartTime(buf, total, true);
                if (parsed >= 0L) {
                    return parsed;
                }
            }
            long parsed = parseProcStartTime(buf, total, false);
            if (parsed >= 0L) {
                return parsed;
            }
        } catch (Throwable ignored) {
        } finally {
            if (fd != null) {
                try {
                    Os.close(fd);
                } catch (Throwable ignored) {
                }
            }
        }
        // Fallback when /proc/<pid>/stat is unreadable: derive a non-negative token from /proc/<pid> stat
        try {
            StructStat st = Os.lstat("/proc/" + pid);
            if (st != null && (st.st_ino != 0L || st.st_ctime != 0L)) {
                return ((st.st_ctime << 24) ^ st.st_ino) & Long.MAX_VALUE;
            }
        } catch (Throwable ignored) {
        }
        return -1L;
    }

    /**
     * Parses Linux /proc/<pid>/stat field 22 (starttime in clock ticks since boot).
     * Handles arbitrary spaces or parentheses inside comm by locating the LAST ')'.
     */
    static long parseProcStartTime(byte[] buf, int len) {
        return parseProcStartTime(buf, len, false);
    }

    static long parseProcStartTime(byte[] buf, int len, boolean requireTerminator) {
        if (buf == null || len <= 0) {
            return -1L;
        }
        int rp = -1;
        for (int i = len - 1; i >= 0; i--) {
            if (buf[i] == ')') {
                rp = i;
                break;
            }
        }
        if (rp < 0) {
            return -1L;
        }
        // Field 2 ends at ')'; space #1 precedes field 3 (state), ..., space #20 precedes field 22 (starttime).
        int spaces = 0;
        int idx = rp + 1;
        while (idx < len && spaces < 20) {
            if (buf[idx] == ' ') {
                spaces++;
            }
            idx++;
        }
        if (spaces != 20 || idx >= len) {
            return -1L;
        }
        long val = 0L;
        boolean anyDigit = false;
        while (idx < len) {
            int c = buf[idx] & 0xFF;
            if (c < '0' || c > '9') {
                break;
            }
            val = val * 10L + (c - '0');
            anyDigit = true;
            idx++;
        }
        if (!anyDigit) {
            return -1L;
        }
        if (requireTerminator && (idx >= len || buf[idx] != ' ')) {
            return -1L;
        }
        return val;
    }

    static boolean isPrivilegedAction2Caller(int callingUid) {
        try {
            if (callingUid == 0 || callingUid == 1000) {
                return true;
            }
            if (callingUid < 0) {
                return false;
            }
            int appId = callingUid % 100000;
            // Non-app system UIDs (<10000) and isolatedProcess UIDs (>=90000) never host
            // MediaProvider, DownloadProvider, Manager, or GET_CONFIGURATION plugins.
            if (appId < 10000 || appId >= 90000) {
                return false;
            }
            int cachedMedia = sMediaAppId;
            int cachedDownloads = sDownloadsAppId;
            if ((cachedMedia >= 10000 && appId == cachedMedia)
                    || (cachedDownloads >= 10000 && appId == cachedDownloads)) {
                return true;
            }
            long identity = Binder.clearCallingIdentity();
            try {
                Object pm = (w0.a != null) ? w0.a.a() : null;
                if (pm == null) {
                    return false;
                }
                ensureAuthPmMethods(pm.getClass());
                if (cachedMedia < 10000) {
                    int id = resolveProviderAppId(pm, "media");
                    if (id >= 10000) {
                        sMediaAppId = id;
                        if (appId == id) {
                            return true;
                        }
                    }
                }
                if (cachedDownloads < 10000) {
                    int id = resolveProviderAppId(pm, "downloads");
                    if (id >= 10000) {
                        sDownloadsAppId = id;
                        if (appId == id) {
                            return true;
                        }
                    }
                }
                // Check per-UID permissions ONCE before iterating packages (avoids redundant N*2
                // reflection calls on shared-UID apps with multiple packages).
                Method checkUid = sMethodCheckUidPerm;
                if (checkUid != null && hasUidStorageIsolationPermission(pm, checkUid, callingUid)) {
                    return true;
                }
                String[] pkgs = getPackagesForUid(pm, callingUid);
                if (pkgs != null) {
                    int userId = callingUid / 100000;
                    for (String pkg : pkgs) {
                        if ("moe.shizuku.redirectstorage".equals(pkg)
                                || "storage.isolation.manager".equals(pkg)
                                || "com.android.providers.media".equals(pkg)
                                || "com.android.providers.media.module".equals(pkg)
                                || "com.google.android.providers.media.module".equals(pkg)
                                || "com.android.providers.downloads".equals(pkg)) {
                            return true;
                        }
                        if (checkUid == null && hasPkgStorageIsolationPermission(pm, pkg, userId)) {
                            return true;
                        }
                    }
                }
                return false;
            } finally {
                Binder.restoreCallingIdentity(identity);
            }
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean hasUidPermissionFast(int callingUid) {
        long identity = Binder.clearCallingIdentity();
        try {
            Object pm = (w0.a != null) ? w0.a.a() : null;
            if (pm == null) {
                return false;
            }
            ensureAuthPmMethods(pm.getClass());
            Method checkUid = sMethodCheckUidPerm;
            if (checkUid != null) {
                return hasUidStorageIsolationPermission(pm, checkUid, callingUid);
            }
            // Fallback only on ROMs lacking IPackageManager.checkUidPermission
            String[] pkgs = getPackagesForUid(pm, callingUid);
            if (pkgs != null) {
                int userId = callingUid / 100000;
                for (String pkg : pkgs) {
                    if (hasPkgStorageIsolationPermission(pm, pkg, userId)) {
                        return true;
                    }
                }
            }
            return false;
        } catch (Throwable ignored) {
            return false;
        } finally {
            Binder.restoreCallingIdentity(identity);
        }
    }

    private static void ensureAuthPmMethods(Class<?> pmClass) {
        if (sCachedAuthPmClass == pmClass) {
            return;
        }
        Method mResolve = null;
        Method mGetPkgs = null;
        Method mCheckUid = null;
        Method mCheckPerm = null;
        try {
            mResolve = (Build.VERSION.SDK_INT >= 33)
                    ? pmClass.getMethod("resolveContentProvider", String.class, long.class, int.class)
                    : pmClass.getMethod("resolveContentProvider", String.class, int.class, int.class);
        } catch (Throwable ignored) {
        }
        try {
            mGetPkgs = pmClass.getMethod("getPackagesForUid", int.class);
        } catch (Throwable ignored) {
        }
        try {
            mCheckUid = pmClass.getMethod("checkUidPermission", String.class, int.class);
        } catch (Throwable ignored) {
        }
        try {
            mCheckPerm = pmClass.getMethod("checkPermission", String.class, String.class, int.class);
        } catch (Throwable ignored) {
        }
        sMethodResolveProvider = mResolve;
        sMethodGetPackagesForUid = mGetPkgs;
        sMethodCheckUidPerm = mCheckUid;
        sMethodCheckPerm = mCheckPerm;
        sCachedAuthPmClass = pmClass;
    }

    private static int resolveProviderAppId(Object pm, String authority) {
        try {
            Method m = sMethodResolveProvider;
            if (m == null) {
                return -1;
            }
            Object info = (Build.VERSION.SDK_INT >= 33)
                    ? m.invoke(pm, authority, Long.valueOf(0L), Integer.valueOf(0))
                    : m.invoke(pm, authority, Integer.valueOf(0), Integer.valueOf(0));
            if (info instanceof ProviderInfo) {
                ProviderInfo pi = (ProviderInfo) info;
                if (pi.applicationInfo != null && pi.applicationInfo.uid >= 10000) {
                    return pi.applicationInfo.uid % 100000;
                }
            }
        } catch (Throwable ignored) {
        }
        return -1;
    }

    private static String[] getPackagesForUid(Object pm, int uid) {
        try {
            Method m = sMethodGetPackagesForUid;
            if (m == null) {
                return null;
            }
            Object res = m.invoke(pm, Integer.valueOf(uid));
            if (res instanceof String[]) {
                return (String[]) res;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static boolean hasUidStorageIsolationPermission(Object pm, Method checkUid, int uid) {
        try {
            Object r1 = checkUid.invoke(pm, "moe.shizuku.redirectstorage.permission.MANAGER", Integer.valueOf(uid));
            if (r1 instanceof Integer && ((Integer) r1).intValue() == 0) {
                return true;
            }
            Object r2 = checkUid.invoke(pm, "moe.shizuku.redirectstorage.permission.GET_CONFIGURATION", Integer.valueOf(uid));
            return r2 instanceof Integer && ((Integer) r2).intValue() == 0;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean hasPkgStorageIsolationPermission(Object pm, String pkg, int userId) {
        Method checkPerm = sMethodCheckPerm;
        if (checkPerm == null) {
            return false;
        }
        try {
            Object r1 = checkPerm.invoke(pm, "moe.shizuku.redirectstorage.permission.MANAGER", pkg, Integer.valueOf(userId));
            if (r1 instanceof Integer && ((Integer) r1).intValue() == 0) {
                return true;
            }
            Object r2 = checkPerm.invoke(pm, "moe.shizuku.redirectstorage.permission.GET_CONFIGURATION", pkg, Integer.valueOf(userId));
            return r2 instanceof Integer && ((Integer) r2).intValue() == 0;
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static void registerServiceBinder(final IBinder strongBinder) {
        if (strongBinder == null) {
            return;
        }
        synchronized (sServiceBinderLock) {
            if (sCurrentServiceBinder != null && sCurrentServiceDeath != null) {
                try {
                    sCurrentServiceBinder.unlinkToDeath(sCurrentServiceDeath, 0);
                } catch (Throwable ignored) {
                }
            }
            a1.c = strongBinder;
            sCurrentServiceBinder = strongBinder;
            sServiceGeneration++;
            clearInitBudget();
            final IBinder.DeathRecipient recipient = new IBinder.DeathRecipient() {
                @Override
                public void binderDied() {
                    synchronized (sServiceBinderLock) {
                        if (sCurrentServiceBinder == strongBinder) {
                            a1.c = null;
                            a1.b.set(false);
                            sCurrentServiceBinder = null;
                            sCurrentServiceDeath = null;
                            Log.i(m0.b.a, "service is dead");
                        }
                    }
                }
            };
            sCurrentServiceDeath = recipient;
            try {
                strongBinder.linkToDeath(recipient, 0);
            } catch (RemoteException unused) {
                if (sCurrentServiceBinder == strongBinder) {
                    a1.c = null;
                    a1.b.set(false);
                    sCurrentServiceBinder = null;
                    sCurrentServiceDeath = null;
                }
            }
        }
    }

    public static void onClientBinderDied(IBinder deadBinder) {
        i0 current = d1.b;
        if (current == null || current.asBinder() == deadBinder) {
            d1.b = null;
            d1.a.clear();
        }
    }

    public static List<?> getInstalledList(Object pm, String methodName, long flags, int userId) {
        if (pm == null) {
            return Collections.emptyList();
        }
        try {
            Class<?> pmClass = pm.getClass();
            Method m = getCachedPmMethod(pmClass, methodName);
            Object slice;
            if (Build.VERSION.SDK_INT >= 33) {
                slice = m.invoke(pm, Long.valueOf(flags), Integer.valueOf(userId));
            } else {
                slice = m.invoke(pm, Integer.valueOf((int) flags), Integer.valueOf(userId));
            }
            if (slice == null) {
                return Collections.emptyList();
            }
            Class<?> sliceClass = slice.getClass();
            Method getList = sCachedSliceGetList;
            if (getList == null || sCachedSliceClass != sliceClass) {
                getList = sliceClass.getMethod("getList");
                sCachedSliceClass = sliceClass;
                sCachedSliceGetList = getList;
            }
            Object result = getList.invoke(slice);
            if (result instanceof List) {
                return (List<?>) result;
            }
            return Collections.emptyList();
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            Log.w(m0.b.a, "getInstalledList(" + methodName + ") target error", cause != null ? cause : e);
            return Collections.emptyList();
        } catch (Throwable th) {
            Log.w(m0.b.a, "getInstalledList(" + methodName + ") failed", th);
            return Collections.emptyList();
        }
    }

    private static Method getCachedPmMethod(Class<?> pmClass, String methodName) throws NoSuchMethodException {
        if ("getInstalledPackages".equals(methodName)) {
            Method cached = sCachedPmMethodPkg;
            if (cached != null && sCachedPmClassPkg == pmClass) {
                return cached;
            }
            Method resolved = (Build.VERSION.SDK_INT >= 33)
                    ? pmClass.getMethod(methodName, long.class, int.class)
                    : pmClass.getMethod(methodName, int.class, int.class);
            sCachedPmClassPkg = pmClass;
            sCachedPmMethodPkg = resolved;
            return resolved;
        }
        if ("getInstalledApplications".equals(methodName)) {
            Method cached = sCachedPmMethodApp;
            if (cached != null && sCachedPmClassApp == pmClass) {
                return cached;
            }
            Method resolved = (Build.VERSION.SDK_INT >= 33)
                    ? pmClass.getMethod(methodName, long.class, int.class)
                    : pmClass.getMethod(methodName, int.class, int.class);
            sCachedPmClassApp = pmClass;
            sCachedPmMethodApp = resolved;
            return resolved;
        }
        return (Build.VERSION.SDK_INT >= 33)
                ? pmClass.getMethod(methodName, long.class, int.class)
                : pmClass.getMethod(methodName, int.class, int.class);
    }

    public static boolean isServiceQueryMethod(String name) {
        return "getService".equals(name)
                || "getService2".equals(name)
                || "waitForService".equals(name)
                || "checkService".equals(name);
    }

    public static boolean hasMinArgs(Object[] args, int minLen) {
        return args != null && args.length >= minLen;
    }

    public static Object invokeTarget(Method method, Object target, Object[] args) throws Throwable {
        try {
            return method.invoke(target, args);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getTargetException();
            if (cause != null) {
                throw cause;
            }
            throw e;
        }
    }

    public static Object wrapServiceResult(u0 handler, String name, Object result) {
        if (result == null) {
            return null;
        }
        if (result instanceof IBinder) {
            return handler.c(name, (IBinder) result);
        }
        try {
            Class<?> cls = result.getClass();
            Field serviceField = sCachedServiceField;
            if (serviceField == null || sCachedServiceMetaClass != cls) {
                serviceField = cls.getDeclaredField("service");
                serviceField.setAccessible(true);
                sCachedServiceMetaClass = cls;
                sCachedServiceField = serviceField;
            }
            Object raw = serviceField.get(result);
            if (raw instanceof IBinder) {
                IBinder binder = (IBinder) raw;
                IBinder wrapped = handler.c(name, binder);
                if (wrapped != binder) {
                    serviceField.set(result, wrapped);
                }
            }
        } catch (NoSuchFieldException ignored) {
        } catch (Throwable th) {
            Log.w(m0.b.a, "wrapServiceResult(" + name + ") failed", th);
        }
        return result;
    }

    public static boolean interceptVoldAppStorageDirs(int code, Parcel data, Parcel reply) {
        if (!sVoldTxInitialized) {
            initVoldTransactionCodes();
        }
        if (code <= 0 || (code != sTxRemountAppStorageDirs && code != sTxUnmountAppStorageDirs)) {
            return false;
        }
        if (data == null) {
            return false;
        }
        int pos = data.dataPosition();
        try {
            data.enforceInterface("android.os.IVold");
            int uid = data.readInt();
            int pid = data.readInt();
            data.setDataPosition(pos);
            if (a1.a.contains(Integer.valueOf(uid))) {
                String op = (code == sTxRemountAppStorageDirs)
                        ? "remountAppStorageDirs"
                        : "unmountAppStorageDirs";
                Log.i(m0.b.a, String.format(Locale.ENGLISH,
                        "%s: isolation is enabled for uid %d (pid %d), skip",
                        op, Integer.valueOf(uid), Integer.valueOf(pid)));
                if (reply != null) {
                    reply.writeNoException();
                }
                return true;
            }
            return false;
        } catch (Throwable th) {
            data.setDataPosition(pos);
            Log.w(m0.b.a, "interceptVoldAppStorageDirs failed", th);
            return false;
        }
    }

    private static synchronized void initVoldTransactionCodes() {
        if (sVoldTxInitialized) {
            return;
        }
        try {
            Class<?> stubClass = Class.forName("android.os.IVold$Stub");
            sTxRemountAppStorageDirs = resolveTxCode(stubClass, "remountAppStorageDirs");
            sTxUnmountAppStorageDirs = resolveTxCode(stubClass, "unmountAppStorageDirs");
            Log.i(m0.b.a, String.format(Locale.ENGLISH,
                    "IVold tx codes: remountAppStorageDirs=%d, unmountAppStorageDirs=%d",
                    Integer.valueOf(sTxRemountAppStorageDirs),
                    Integer.valueOf(sTxUnmountAppStorageDirs)));
        } catch (Throwable th) {
            Log.w(m0.b.a, "initVoldTransactionCodes failed", th);
        } finally {
            sVoldTxInitialized = true;
        }
    }

    private static int resolveTxCode(Class<?> stubClass, String methodName) {
        try {
            Field f = stubClass.getDeclaredField("TRANSACTION_" + methodName);
            f.setAccessible(true);
            return f.getInt(null);
        } catch (Throwable ignored) {
        }
        try {
            h1.a dummy = new h1.a();
            dummy.a = -1;
            Method asInterface = stubClass.getDeclaredMethod("asInterface", IBinder.class);
            Object proxy = asInterface.invoke(null, dummy);
            if (proxy != null) {
                for (Method m : proxy.getClass().getDeclaredMethods()) {
                    if (methodName.equals(m.getName())) {
                        Class<?>[] pts = m.getParameterTypes();
                        Object[] args = new Object[pts.length];
                        for (int i = 0; i < pts.length; i++) {
                            if (pts[i] == int.class) {
                                args[i] = Integer.valueOf(0);
                            } else if (pts[i] == long.class) {
                                args[i] = Long.valueOf(0L);
                            } else if (pts[i] == boolean.class) {
                                args[i] = Boolean.FALSE;
                            } else if (pts[i] == String[].class) {
                                args[i] = new String[0];
                            } else {
                                args[i] = null;
                            }
                        }
                        m.setAccessible(true);
                        m.invoke(proxy, args);
                        if (dummy.a > 0) {
                            return dummy.a;
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return -1;
    }

    public static boolean isExternalVolume(String volume) {
        return "external".equalsIgnoreCase(volume) || "external_primary".equalsIgnoreCase(volume);
    }

    /**
     * Hooked into q0.h when an isolated app has zero accessible folders, replacing upstream's
     * tautology "volume_name != 'external_primary' OR (volume_name = 'external_primary')"
     * with an owner/sandbox-only predicate so metadata across /sdcard cannot leak.
     */
    @SuppressWarnings({"unchecked", "rawtypes"})
    public static void appendNoFolderMediaFilter(
            StringBuilder sb, ArrayList args, ModulePackageConfig cfg, int userId) {
        if (sb == null || args == null) {
            return;
        }
        if (Build.VERSION.SDK_INT >= 29) {
            if (cfg != null && !TextUtils.isEmpty(cfg.a)) {
                sb.append(" AND (owner_package_name = ?)");
                args.add(cfg.a);
                return;
            }
        } else if (cfg != null && !TextUtils.isEmpty(cfg.e)) {
            String target = cfg.e.replace('\\', '/');
            while (target.startsWith("/")) {
                target = target.substring(1);
            }
            while (target.endsWith("/")) {
                target = target.substring(0, target.length() - 1);
            }
            if (!target.isEmpty()) {
                sb.append(" AND (_data LIKE ?)");
                args.add("/storage/emulated/" + userId + "/" + target + "/%");
                return;
            }
        }
        sb.append(" AND (1 = 0)");
    }

    /**
     * Hooked at entry of q0.g (insert/bulkInsert/update) to canonicalize _data and relative_path
     * so ".." traversal, backslashes, or alternate primary storage aliases (/storage/self/primary,
     * /data/media, /mnt/.../emulated) cannot bypass prefix checks.
     */
    public static void sanitizeMediaContentValues(ContentValues cv, int callingUid) {
        if (cv == null) {
            return;
        }
        int userId = callingUid / 100000;
        String dataPath = cv.getAsString("_data");
        if (!TextUtils.isEmpty(dataPath)) {
            String dl = dataPath.toLowerCase(Locale.ENGLISH);
            if (dataPath.indexOf("..") >= 0 || dataPath.indexOf('\\') >= 0
                    || dl.startsWith("/storage/self/primary")
                    || dl.startsWith("/sdcard")
                    || dl.startsWith("/data/media/")
                    || dl.startsWith("/mnt/")) {
                String norm = normalizeStoragePath(dataPath, userId);
                if (norm != null && !norm.equals(dataPath)) {
                    cv.put("_data", norm);
                }
            }
        }
        if (Build.VERSION.SDK_INT >= 29) {
            String relPath = cv.getAsString("relative_path");
            if (!TextUtils.isEmpty(relPath) && (relPath.indexOf("..") >= 0 || relPath.indexOf('\\') >= 0)) {
                String canon = canonicalizeLexicalPath("/" + relPath);
                if (canon == null || "/".equals(canon)) {
                    // Traversal climbed to or above storage root -> force unmatchable path
                    cv.put("relative_path", "__si_blocked__/");
                } else {
                    String cleaned = canon.substring(1);
                    if (!cleaned.endsWith("/")) {
                        cleaned = cleaned + "/";
                    }
                    cv.put("relative_path", cleaned);
                }
            }
        }
    }

    // =========================================================================
    // Clean-Room Provider Guard (zero daemon, zero kprobe, zero POSIX I/O cost)
    // =========================================================================

    /**
     * Hooked at entry of s.onTransact(code, data, reply, flags).
     * Guards openFile(14), openAssetFile(15), openTypedAssetFile(23), and applyBatch(20)
     * for isolated apps on MediaProvider / DownloadProvider.
     */
    public static boolean guardContentProviderTransact(
            s proxy, int code, Parcel data, Parcel reply, int flags) throws RemoteException {
        if (code != TX_OPEN_FILE
                && code != TX_OPEN_ASSET_FILE
                && code != TX_OPEN_TYPED_ASSET_FILE
                && code != TX_APPLY_BATCH) {
            return false;
        }
        int callingUid = Binder.getCallingUid();
        if (callingUid == r0.a || data == null || reply == null) {
            return false;
        }
        ModulePackageConfig cfg = d1.a(callingUid);
        if (cfg == null) {
            return false;
        }
        ContentProviderNative nativeProxy = proxy.b;
        h handler = getHandler(nativeProxy);
        boolean isMedia = (handler == q0.a);
        boolean isDownload = (handler == v.a);
        if (!isMedia && !isDownload) {
            return false;
        }

        if (code == TX_APPLY_BATCH) {
            return guardApplyBatch(proxy, nativeProxy, code, data, reply, flags, callingUid, cfg, isMedia);
        }
        if (!isMedia) {
            return false;
        }
        return guardMediaOpenFile(proxy, nativeProxy, code, data, reply, flags, callingUid, cfg);
    }

    private static boolean guardMediaOpenFile(
            s proxy, ContentProviderNative nativeProxy, int code, Parcel data, Parcel reply, int flags,
            int callingUid, ModulePackageConfig cfg) throws RemoteException {
        int dataPos = data.dataPosition();
        Uri uri;
        String mode;
        try {
            skipProviderCallerHeader(data);
            uri = Uri.CREATOR.createFromParcel(data);
            mode = (code == TX_OPEN_TYPED_ASSET_FILE) ? "r" : data.readString();
        } catch (Throwable th) {
            data.setDataPosition(dataPos);
            return false;
        } finally {
            data.setDataPosition(dataPos);
        }

        if (uri == null || !"media".equals(uri.getAuthority()) || !isExternalVolume(q0.f(uri))) {
            return false;
        }

        int userId = callingUid / 100000;
        int callingPid = Binder.getCallingPid();
        boolean isWrite = mode != null && (mode.indexOf('w') >= 0 || mode.indexOf('t') >= 0);
        boolean isTrunc = mode != null && mode.indexOf('t') >= 0;

        // Pre-open check: run eagerly only for write/truncate (to block destructive disk changes
        // before MediaProvider opens the file). Read-only opens verify /proc/self/fd/<fd> in ~5us
        // first and only fall back to preCheckMediaUri() if the path is outside allowed folders.
        IContentProvider provider = getUnderlyingProvider(nativeProxy);
        PreCheckResult pre = null;
        boolean hasGrant = false;
        if (isWrite) {
            pre = preCheckMediaUri(provider, uri, userId, cfg);
            if (!pre.owned) {
                if (pre.decided && !pre.allowed) {
                    hasGrant = hasDynamicUriGrant(uri, callingPid, callingUid, true);
                    if (!hasGrant) {
                        writeDeniedException(reply, "openFile(" + mode + ") pre-check denied", uri, callingUid);
                        return true;
                    }
                } else if (isTrunc && !pre.decided) {
                    hasGrant = hasDynamicUriGrant(uri, callingPid, callingUid, true);
                    if (!hasGrant) {
                        writeDeniedException(reply, "openFile(" + mode + ") truncate pre-check uncertain", uri, callingUid);
                        return true;
                    }
                }
            }
        }

        // Forward to real MediaProvider Binder
        data.setDataPosition(dataPos);
        boolean handled = proxy.a.transact(code, data, reply, flags);
        if (!handled) {
            return false;
        }

        // Post-open FD real-path verification via /proc/self/fd/<fd>
        reply.setDataPosition(0);
        if (reply.dataSize() < 4 || reply.readInt() != 0) {
            reply.setDataPosition(0);
            return true; // Exception already written by MediaProvider
        }
        if (reply.dataAvail() < 4 || reply.readInt() == 0) {
            reply.setDataPosition(0);
            return true; // Null result
        }

        ParcelFileDescriptor pfd = null;
        AssetFileDescriptor afd = null;
        try {
            if (code == TX_OPEN_FILE) {
                pfd = ParcelFileDescriptor.CREATOR.createFromParcel(reply);
            } else {
                afd = AssetFileDescriptor.CREATOR.createFromParcel(reply);
                if (afd != null) {
                    pfd = afd.getParcelFileDescriptor();
                }
            }
            if (pfd == null) {
                reply.setDataPosition(0);
                return true;
            }
            int fd = pfd.getFd();
            if (fd < 0 || (pre != null && pre.owned) || hasGrant) {
                reply.setDataPosition(0);
                return true;
            }
            String realPath = null;
            try {
                realPath = Os.readlink("/proc/self/fd/" + fd);
                if (realPath != null && realPath.endsWith(" (deleted)")) {
                    realPath = realPath.substring(0, realPath.length() - 10);
                }
            } catch (Throwable ignored) {
            }
            if (!isFdPathAllowed(realPath, uri, userId, cfg, false)) {
                boolean owned = (pre != null)
                        ? pre.owned
                        : preCheckMediaUri(provider, uri, userId, cfg).owned;
                if (!owned && !hasDynamicUriGrant(uri, callingPid, callingUid, isWrite)) {
                    closeQuietly(afd != null ? afd : pfd);
                    afd = null;
                    pfd = null;
                    reply.setDataPosition(0);
                    reply.setDataSize(0);
                    writeDeniedException(reply, "fd outside allowed scope: " + realPath, uri, callingUid);
                    return true;
                }
            }
            reply.setDataPosition(0);
            return true;
        } catch (Throwable th) {
            Log.w(m0.b.a, "ProviderGuard: post-open inspect error", th);
            reply.setDataPosition(0);
            return true;
        } finally {
            closeQuietly(afd != null ? afd : pfd);
        }
    }

    private static boolean guardApplyBatch(
            s proxy, ContentProviderNative nativeProxy, int code, Parcel data, Parcel reply, int flags,
            int callingUid, ModulePackageConfig cfg, boolean isMedia) throws RemoteException {
        int dataPos = data.dataPosition();
        List<ContentProviderOperation> ops;
        try {
            skipProviderCallerHeader(data);
            data.readString(); // authority
            int count = data.readInt();
            if (count <= 0) {
                data.setDataPosition(dataPos);
                return false;
            }
            if (count > 4096) {
                data.setDataPosition(dataPos);
                writeDeniedException(reply, "applyBatch too many ops: " + count, null, callingUid);
                return true;
            }
            ops = new ArrayList<>(count);
            for (int i = 0; i < count; i++) {
                ops.add(ContentProviderOperation.CREATOR.createFromParcel(data));
            }
        } catch (Throwable th) {
            data.setDataPosition(dataPos);
            return false;
        } finally {
            data.setDataPosition(dataPos);
        }

        int userId = callingUid / 100000;
        IContentProvider provider = getUnderlyingProvider(nativeProxy);
        resolveCpoFields();

        for (int i = 0; i < ops.size(); i++) {
            ContentProviderOperation op = ops.get(i);
            if (op == null) {
                continue;
            }
            Uri uri = op.getUri();
            if (uri == null) {
                continue;
            }
            if (isMedia) {
                if (!"media".equals(uri.getAuthority()) || !isExternalVolume(q0.f(uri))) {
                    continue;
                }
                if (hasBackRefValues(op)) {
                    writeDeniedException(reply, "applyBatch back-reference values denied", uri, callingUid);
                    return true;
                }
                ContentValues cv = getCpoValues(op);
                if (op.isInsert() || op.isUpdate()) {
                    if (!isContentValuesAllowedForMedia(uri, cv, op.isInsert(), userId, cfg)) {
                        writeDeniedException(reply, "applyBatch write outside allowed scope", uri, callingUid);
                        return true;
                    }
                } else if (op.isDelete()) {
                    PreCheckResult pre = preCheckMediaUri(provider, uri, userId, cfg);
                    if (!pre.owned && (!pre.decided || !pre.allowed)) {
                        writeDeniedException(reply, "applyBatch delete outside allowed scope", uri, callingUid);
                        return true;
                    }
                }
            } else {
                // DownloadProvider applyBatch
                if (op.isInsert() || op.isUpdate()) {
                    ContentValues cv = getCpoValues(op);
                    if (cv != null) {
                        String hint = cv.getAsString("hint");
                        if (hint != null && !isDownloadHintAllowed(hint, userId, cfg)) {
                            writeDeniedException(reply, "applyBatch download hint outside allowed scope", uri, callingUid);
                            return true;
                        }
                    }
                }
            }
        }

        // All batch operations validated; forward cleanly to original provider
        data.setDataPosition(dataPos);
        return proxy.a.transact(code, data, reply, flags);
    }

    /**
     * Hooked into q0.b(m) to enforce fail-closed rejection on MediaProvider update()
     * when an isolated app attempts to move or place _data / relative_path outside allowed folders.
     */
    public static void guardMediaUpdate(m updateReq) {
        if (updateReq == null || updateReq.c == null || updateReq.b == null) {
            return;
        }
        int callingUid = Binder.getCallingUid();
        if (callingUid == r0.a) {
            return;
        }
        Uri uri = updateReq.b;
        if (!isExternalVolume(q0.f(uri))) {
            return;
        }
        ModulePackageConfig cfg = d1.a(callingUid);
        if (cfg == null) {
            return;
        }
        ContentValues cv = updateReq.c;
        boolean hasData = cv.containsKey("_data") && cv.get("_data") != null;
        boolean hasRel = cv.containsKey("relative_path") && cv.get("relative_path") != null;
        if (!hasData && !hasRel) {
            return; // Metadata-only update (e.g. IS_PENDING, TITLE) -> allow
        }
        int userId = callingUid / 100000;
        if (!isContentValuesAllowedForMedia(uri, cv, false, userId, cfg)) {
            Log.w(m0.b.a, "ProviderGuard: blocked media update placement uri=" + uri + " uid=" + callingUid);
            throw new SecurityException("Permission Denial: writing " + uri + " requires permission");
        }
    }

    /**
     * Hooked at entry of v.f(String, ModulePackageConfig, ContentValues) to canonicalize
     * DownloadProvider "hint" file:// URIs and block ".." path traversal before prefix checks.
     */
    public static void sanitizeDownloadHint(ContentValues cv) {
        if (cv == null) {
            return;
        }
        String hint = cv.getAsString("hint");
        if (hint == null || (hint.indexOf("..") < 0 && hint.indexOf('\\') < 0)) {
            return;
        }
        try {
            Uri parsed = Uri.parse(hint);
            if (!"file".equalsIgnoreCase(parsed.getScheme())) {
                return;
            }
            String rawPath = parsed.getPath();
            if (TextUtils.isEmpty(rawPath)) {
                return;
            }
            String canonical = canonicalizeLexicalPath(rawPath);
            if (canonical != null && !canonical.equals(rawPath)) {
                cv.put("hint", "file://" + canonical);
            }
        } catch (Throwable ignored) {
        }
    }

    // -------------------------------------------------------------------------
    // Provider Guard internal helpers
    // -------------------------------------------------------------------------

    private static final class PreCheckResult {
        final boolean owned;
        final boolean decided;
        final boolean allowed;

        PreCheckResult(boolean owned, boolean decided, boolean allowed) {
            this.owned = owned;
            this.decided = decided;
            this.allowed = allowed;
        }
    }

    private static PreCheckResult preCheckMediaUri(
            IContentProvider provider, Uri uri, int userId, ModulePackageConfig cfg) {
        if (provider == null || uri == null) {
            return new PreCheckResult(false, false, false);
        }
        // Only item URIs (ending with numeric ID) can be reliably pre-queried
        String lastSeg = uri.getLastPathSegment();
        if (TextUtils.isEmpty(lastSeg) || !TextUtils.isDigitsOnly(lastSeg)) {
            return new PreCheckResult(false, false, false);
        }
        long token = Binder.clearCallingIdentity();
        Cursor cursor = null;
        try {
            String[] proj = (Build.VERSION.SDK_INT >= 29)
                    ? new String[]{"_data", "relative_path", "owner_package_name"}
                    : new String[]{"_data"};
            cursor = queryDirect(provider, uri, proj);
            if (cursor == null || !cursor.moveToFirst()) {
                return new PreCheckResult(false, false, false);
            }
            if (Build.VERSION.SDK_INT >= 29) {
                int ownerIdx = cursor.getColumnIndex("owner_package_name");
                if (ownerIdx >= 0) {
                    String owner = cursor.getString(ownerIdx);
                    if (owner != null && owner.equals(cfg.a)) {
                        return new PreCheckResult(true, true, true);
                    }
                }
            }
            int dataIdx = cursor.getColumnIndex("_data");
            String dataPath = (dataIdx >= 0) ? cursor.getString(dataIdx) : null;
            if (!TextUtils.isEmpty(dataPath)) {
                return new PreCheckResult(false, true, isFdPathAllowed(dataPath, uri, userId, cfg, false));
            }
            if (Build.VERSION.SDK_INT >= 29) {
                int relIdx = cursor.getColumnIndex("relative_path");
                String relPath = (relIdx >= 0) ? cursor.getString(relIdx) : null;
                if (!TextUtils.isEmpty(relPath)) {
                    String synth = "/storage/emulated/" + userId + "/" + relPath;
                    return new PreCheckResult(false, true, isFdPathAllowed(synth, uri, userId, cfg, false));
                }
            }
            return new PreCheckResult(false, false, false);
        } catch (Throwable ignored) {
            return new PreCheckResult(false, false, false);
        } finally {
            closeQuietly(cursor);
            Binder.restoreCallingIdentity(token);
        }
    }

    private static String getSelfPackageName() {
        String pkg = sSelfPackageName;
        if (pkg != null) {
            return pkg;
        }
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Object res = at.getMethod("currentPackageName").invoke(null);
            if (res instanceof String && !TextUtils.isEmpty((String) res)) {
                pkg = (String) res;
            }
        } catch (Throwable ignored) {
        }
        if (pkg == null) {
            pkg = (Build.VERSION.SDK_INT >= 30)
                    ? "com.android.providers.media.module"
                    : "com.android.providers.media";
        }
        sSelfPackageName = pkg;
        return pkg;
    }

    private static Cursor queryDirect(IContentProvider provider, Uri uri, String[] proj) throws RemoteException {
        int sdk = Build.VERSION.SDK_INT;
        String selfPkg = getSelfPackageName();
        if (sdk >= 31 || (sdk == 30 && Build.VERSION.PREVIEW_SDK_INT > 0)) {
            AttributionSource src = new AttributionSource.Builder(r0.a)
                    .setPackageName(selfPkg)
                    .build();
            return provider.query(src, uri, proj, (Bundle) null, null);
        } else if (sdk >= 30) {
            return provider.query(selfPkg, null, uri, proj, (Bundle) null, null);
        } else {
            return provider.query(selfPkg, uri, proj, (Bundle) null, null);
        }
    }

    /**
     * Checks whether the caller holds an explicit dynamic URI permission grant
     * (e.g. from System Gallery, Photo Picker, SAF, or Share Sheet), which does NOT
     * trigger on static READ_EXTERNAL_STORAGE / READ_MEDIA_* manifest permissions.
     */
    private static boolean hasDynamicUriGrant(Uri uri, int callingPid, int callingUid, boolean isWrite) {
        if (uri == null || callingUid <= 1000) {
            return false;
        }
        long token = Binder.clearCallingIdentity();
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Object app = at.getMethod("currentApplication").invoke(null);
            if (!(app instanceof Context)) {
                return false;
            }
            int modeFlag = isWrite
                    ? Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                    : Intent.FLAG_GRANT_READ_URI_PERMISSION;
            return ((Context) app).checkUriPermission(uri, callingPid, callingUid, modeFlag)
                    == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable ignored) {
            return false;
        } finally {
            Binder.restoreCallingIdentity(token);
        }
    }

    private static boolean isFdPathAllowed(
            String rawPath, Uri uri, int userId, ModulePackageConfig cfg, boolean isContentValues) {
        if (TextUtils.isEmpty(rawPath)) {
            return false;
        }
        String norm = normalizeStoragePath(rawPath, userId);
        if (norm == null) {
            return false;
        }
        String lower = norm.toLowerCase(Locale.ENGLISH);
        // Deny bare shared-storage roots that attempt to bypass prefix checks
        if ("/storage/emulated".equals(lower) || "/data/media".equals(lower)) {
            return false;
        }
        // Paths outside emulated primary shared storage (e.g. app-private /data/user or external SD UUID)
        // are not governed by emulated storage folder lists.
        if (!lower.startsWith("/storage/emulated/")) {
            return true;
        }
        // Allow MediaProvider thumbnail cache when opening thumbnail URIs
        if (lower.contains("/.thumbnails/") && uri != null) {
            String up = uri.getPath();
            if (up != null && up.contains("/thumbnails")) {
                return true;
            }
        }
        return isNormalizedEmulatedPathAllowed(lower, userId, cfg, isContentValues);
    }

    private static boolean isNormalizedEmulatedPathAllowed(
            String lowerNormPath, int userId, ModulePackageConfig cfg, boolean isContentValues) {
        String userPrefix = "/storage/emulated/" + userId + "/";
        if (!lowerNormPath.startsWith(userPrefix)) {
            return false;
        }
        String rel = lowerNormPath.substring(userPrefix.length());
        if (rel.isEmpty()) {
            return false;
        }

        // 1. App's own sandbox target directory (cfg.e, e.g. Android/data/<pkg>/sdcard)
        if (!TextUtils.isEmpty(cfg.e) && matchesFolderPrefix(rel, cfg.e)) {
            return true;
        }

        // 2. App's own private external directories (Android/data|obb|media/<pkg>)
        if (!TextUtils.isEmpty(cfg.a)) {
            String pkgLower = cfg.a.toLowerCase(Locale.ENGLISH);
            if (matchesFolderPrefix(rel, "android/data/" + pkgLower)
                    || matchesFolderPrefix(rel, "android/obb/" + pkgLower)
                    || matchesFolderPrefix(rel, "android/media/" + pkgLower)) {
                return true;
            }
        }

        // 3. Accessible folders (cfg.f)
        if (cfg.f != null) {
            for (int i = 0; i < cfg.f.size(); i++) {
                Object o = cfg.f.get(i);
                if (o instanceof String && matchesFolderPrefix(rel, (String) o)) {
                    return true;
                }
            }
        }

        // 4. Cross-app mount dirs (cfg.g): on real host paths only pair.first (source) is permitted
        if (matchesPairSet(rel, cfg.g, true, isContentValues)) {
            return true;
        }

        // 5. Export / observer folders (cfg.h): real host path is pair.second; pre-rewrite CV may use pair.first
        if (matchesPairSet(rel, cfg.h, isContentValues, true)) {
            return true;
        }

        return false;
    }

    private static boolean matchesPairSet(
            String relLower, Set<?> pairSet, boolean checkFirst, boolean checkSecond) {
        if (pairSet == null || pairSet.isEmpty()) {
            return false;
        }
        for (Object item : pairSet) {
            if (item instanceof Pair) {
                Pair<?, ?> p = (Pair<?, ?>) item;
                if (checkFirst && p.first instanceof String && matchesFolderPrefix(relLower, (String) p.first)) {
                    return true;
                }
                if (checkSecond && p.second instanceof String && matchesFolderPrefix(relLower, (String) p.second)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean matchesFolderPrefix(String relLower, String folder) {
        if (TextUtils.isEmpty(folder)) {
            return false;
        }
        String f = folder.replace('\\', '/').toLowerCase(Locale.ENGLISH);
        while (f.startsWith("/")) {
            f = f.substring(1);
        }
        while (f.endsWith("/")) {
            f = f.substring(0, f.length() - 1);
        }
        if (f.isEmpty()) {
            return false;
        }
        return relLower.equals(f) || relLower.startsWith(f + "/");
    }

    private static boolean isContentValuesAllowedForMedia(
            Uri uri, ContentValues cv, boolean isInsert, int userId, ModulePackageConfig cfg) {
        if (cv == null) {
            return !isInsert;
        }
        String dataPath = cv.getAsString("_data");
        String relPath = cv.getAsString("relative_path");
        if (cv.containsKey("_data") && cv.get("_data") != null) {
            if (TextUtils.isEmpty(dataPath) || !isFdPathAllowed(dataPath, uri, userId, cfg, true)) {
                return false;
            }
        }
        if (cv.containsKey("relative_path") && cv.get("relative_path") != null) {
            if (TextUtils.isEmpty(relPath)) {
                return false;
            }
            String synth = "/storage/emulated/" + userId + "/" + relPath;
            if (!isFdPathAllowed(synth, uri, userId, cfg, true)) {
                return false;
            }
        }
        if (isInsert && TextUtils.isEmpty(dataPath) && TextUtils.isEmpty(relPath)) {
            // Unspecified insert target defaults to the collection's primary root folder
            String defDir = defaultDirForMediaUri(uri);
            if (defDir == null) {
                return false;
            }
            return isNormalizedEmulatedPathAllowed(
                    "/storage/emulated/" + userId + "/" + defDir + "/_", userId, cfg, true);
        }
        return true;
    }

    private static String defaultDirForMediaUri(Uri uri) {
        if (uri == null) {
            return null;
        }
        String p = uri.getPath();
        if (p == null) {
            return null;
        }
        String lp = p.toLowerCase(Locale.ENGLISH);
        if (lp.contains("/images/")) {
            return "pictures";
        }
        if (lp.contains("/video/")) {
            return "movies";
        }
        if (lp.contains("/audio/")) {
            return "music";
        }
        if (lp.contains("/downloads")) {
            return "download";
        }
        return null;
    }

    private static boolean isDownloadHintAllowed(String hint, int userId, ModulePackageConfig cfg) {
        try {
            Uri parsed = Uri.parse(hint);
            if (!"file".equalsIgnoreCase(parsed.getScheme())) {
                return true;
            }
            String rawPath = parsed.getPath();
            if (TextUtils.isEmpty(rawPath)) {
                return true;
            }
            return isFdPathAllowed(rawPath, null, userId, cfg, true);
        } catch (Throwable ignored) {
            return false;
        }
    }

    /**
     * Normalize storage paths across FUSE/lowerfs/symlink/dual-app prefixes into
     * canonical "/storage/emulated/<userId>/..." form with all ".." resolved.
     */
    static String normalizeStoragePath(String rawPath, int userId) {
        if (TextUtils.isEmpty(rawPath)) {
            return null;
        }
        String canon = canonicalizeLexicalPath(rawPath);
        if (canon == null) {
            return null;
        }
        String lower = canon.toLowerCase(Locale.ENGLISH);
        String suffix = null;
        if (lower.startsWith("/storage/self/primary/")) {
            suffix = canon.substring("/storage/self/primary/".length());
        } else if (lower.equals("/storage/self/primary")) {
            suffix = "";
        } else if (lower.startsWith("/sdcard/")) {
            suffix = canon.substring("/sdcard/".length());
        } else if (lower.equals("/sdcard")) {
            suffix = "";
        } else if (lower.startsWith("/data/media/")) {
            suffix = stripLeadingUserSegment(canon.substring("/data/media/".length()));
        } else if (lower.startsWith("/mnt/user/")
                || lower.startsWith("/mnt/pass_through/")
                || lower.startsWith("/mnt/androidwritable/")
                || lower.startsWith("/mnt/installer/")) {
            int idx = lower.indexOf("/emulated/");
            if (idx > 0) {
                suffix = stripLeadingUserSegment(canon.substring(idx + "/emulated/".length()));
            }
        } else if (lower.startsWith("/mnt/runtime/")) {
            int idx = lower.indexOf("/emulated/");
            if (idx > 0) {
                suffix = stripLeadingUserSegment(canon.substring(idx + "/emulated/".length()));
            }
        } else if (userId == 999 && lower.startsWith("/storage/emulated/0/")) {
            // Dual-app / clone user 999: MediaProvider often reports host user 0 path prefix
            suffix = canon.substring("/storage/emulated/0/".length());
        }

        if (suffix != null) {
            return suffix.isEmpty()
                    ? "/storage/emulated/" + userId
                    : "/storage/emulated/" + userId + "/" + suffix;
        }
        return canon;
    }

    private static String stripLeadingUserSegment(String rest) {
        int slash = rest.indexOf('/');
        if (slash < 0) {
            return TextUtils.isDigitsOnly(rest) ? "" : rest;
        }
        String first = rest.substring(0, slash);
        return TextUtils.isDigitsOnly(first) ? rest.substring(slash + 1) : rest;
    }

    static String canonicalizeLexicalPath(String rawPath) {
        String p = rawPath.replace('\\', '/');
        String[] parts = p.split("/");
        ArrayDeque<String> stack = new ArrayDeque<>();
        for (String seg : parts) {
            if (seg.isEmpty() || ".".equals(seg)) {
                continue;
            }
            if ("..".equals(seg)) {
                if (!stack.isEmpty()) {
                    stack.removeLast();
                }
            } else {
                stack.addLast(seg);
            }
        }
        if (stack.isEmpty()) {
            return "/";
        }
        StringBuilder sb = new StringBuilder();
        for (String seg : stack) {
            sb.append('/').append(seg);
        }
        return sb.toString();
    }

    private static void skipProviderCallerHeader(Parcel data) {
        data.enforceInterface("android.content.IContentProvider");
        int sdk = Build.VERSION.SDK_INT;
        if (sdk >= 31 || (sdk == 30 && Build.VERSION.PREVIEW_SDK_INT > 0)) {
            AttributionSource.CREATOR.createFromParcel(data);
        } else if (sdk >= 30) {
            data.readString();
            data.readString();
        } else {
            data.readString();
        }
    }

    private static h getHandler(ContentProviderNative nativeProxy) {
        if (nativeProxy instanceof r) {
            return ((r) nativeProxy).b;
        }
        if (nativeProxy instanceof q) {
            return ((q) nativeProxy).b;
        }
        if (nativeProxy instanceof o) {
            return ((o) nativeProxy).b;
        }
        return null;
    }

    private static IContentProvider getUnderlyingProvider(ContentProviderNative nativeProxy) {
        if (nativeProxy instanceof r) {
            return ((r) nativeProxy).a;
        }
        if (nativeProxy instanceof q) {
            return ((q) nativeProxy).a;
        }
        if (nativeProxy instanceof o) {
            return ((o) nativeProxy).a;
        }
        return null;
    }

    private static void resolveCpoFields() {
        if (sCpoFieldsResolved) {
            return;
        }
        try {
            Field fVal = ContentProviderOperation.class.getDeclaredField("mValues");
            fVal.setAccessible(true);
            sCpoValuesField = fVal;
        } catch (Throwable ignored) {
        }
        try {
            Field fBack = ContentProviderOperation.class.getDeclaredField("mValuesBackReferences");
            fBack.setAccessible(true);
            sCpoValuesBackRefField = fBack;
        } catch (Throwable ignored) {
        }
        sCpoFieldsResolved = true;
    }

    private static ContentValues getCpoValues(ContentProviderOperation op) {
        try {
            Field f = sCpoValuesField;
            if (f == null) {
                return null;
            }
            Object v = f.get(op);
            if (v instanceof ContentValues) {
                return (ContentValues) v;
            }
            // Android 11+ (API 30+): mValues is ArrayMap<String, Object>
            if (v instanceof Map) {
                Map<?, ?> map = (Map<?, ?>) v;
                ContentValues cv = new ContentValues();
                for (Map.Entry<?, ?> entry : map.entrySet()) {
                    if (entry.getKey() instanceof String) {
                        String key = (String) entry.getKey();
                        Object val = entry.getValue();
                        if (val instanceof String) {
                            cv.put(key, (String) val);
                        } else if (val instanceof Integer) {
                            cv.put(key, (Integer) val);
                        } else if (val instanceof Long) {
                            cv.put(key, (Long) val);
                        } else if (val == null) {
                            cv.putNull(key);
                        }
                    }
                }
                return cv;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static boolean hasBackRefValues(ContentProviderOperation op) {
        try {
            Field fBack = sCpoValuesBackRefField;
            if (fBack != null) {
                Object v = fBack.get(op);
                if (v instanceof ContentValues) {
                    if (((ContentValues) v).size() > 0) {
                        return true;
                    }
                } else if (v != null) {
                    return true;
                }
            }
            // Android 11+ (API 30+): BackReference objects live inside mValues ArrayMap
            Field fVal = sCpoValuesField;
            if (fVal != null) {
                Object v = fVal.get(op);
                if (v instanceof Map) {
                    for (Object val : ((Map<?, ?>) v).values()) {
                        if (val != null && val.getClass().getName().endsWith("BackReference")) {
                            return true;
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static void writeDeniedException(Parcel reply, String reason, Uri uri, int callingUid) {
        Log.w(m0.b.a, "ProviderGuard: " + reason + " uri=" + uri + " uid=" + callingUid);
        reply.writeException(new SecurityException("Permission Denial: accessing " + uri + " requires permission"));
    }

    private static void closeQuietly(Closeable c) {
        if (c != null) {
            try {
                c.close();
            } catch (Throwable ignored) {
            }
        }
    }
}
