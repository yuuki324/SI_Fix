/*
 * SI_Fix - Compatibility & Reliability Fix for Storage Isolation v29.0.1
 * Copyright (C) 2026 SI_Fix Contributors
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */
package rikka.storageisolation;

import android.os.Binder;
import android.os.Build;
import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;
import android.util.Log;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Clean-room compatibility and hardening helper merged into main.dex on-device.
 */
public final class CompatFix {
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

    private static final Object sServiceBinderLock = new Object();
    private static IBinder sCurrentServiceBinder;
    private static IBinder.DeathRecipient sCurrentServiceDeath;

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

    public static boolean preCheckSrBinder(Parcel data) {
        if (data == null) {
            return false;
        }
        int pos = data.dataPosition();
        try {
            data.enforceInterface("android.app.IActivityManager");
            int action = data.readInt();
            data.setDataPosition(pos);
            if (action == 2) {
                return a1.b.get();
            }
            return Binder.getCallingUid() == 0;
        } catch (Throwable ignored) {
            data.setDataPosition(pos);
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
        return "external".equals(volume) || "external_primary".equals(volume);
    }
}
