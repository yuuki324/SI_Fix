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

import android.content.pm.PackageInfo;
import android.os.Build;
import android.util.Log;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Collections;
import java.util.List;

/**
 * Clean-room compatibility and hardening helper merged into server-v355.dex on-device.
 */
public final class ServerCompatFix {
    private static volatile Class<?> sCachedPmClassPkg;
    private static volatile Method sCachedPmMethodPkg;
    private static volatile Class<?> sCachedPmClassApp;
    private static volatile Method sCachedPmMethodApp;
    private static volatile Class<?> sCachedSliceClass;
    private static volatile Method sCachedSliceGetList;

    private ServerCompatFix() {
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
            Log.w("PackageManagerApisWrapper", "getInstalledList(" + methodName + ") target error", cause != null ? cause : e);
            return Collections.emptyList();
        } catch (Throwable th) {
            Log.w("PackageManagerApisWrapper", "getInstalledList(" + methodName + ") failed", th);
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

    public static boolean canInsertFileMonitor(int callingUid) {
        if (callingUid == 0 || callingUid == 1000) {
            return true;
        }
        if (Build.VERSION.SDK_INT < 30) {
            return true;
        }
        if (i0.\u6ca1\u6536\u732b\u62b1\u6795.contains(Integer.valueOf(callingUid))) {
            return true;
        }
        int appId = callingUid % 100000;
        if (v2.\u574f\u8036() == appId || v2.\u7830\u7830\u7830() == appId) {
            return true;
        }
        return false;
    }

    public static void grantAndroid13PlusMediaPerms(PackageInfo pi, String pkg, int userId, int uid) {
        if (pi == null || pi.applicationInfo == null || pi.requestedPermissions == null) {
            return;
        }
        String[] perms = pi.requestedPermissions;
        int sdk = Build.VERSION.SDK_INT;
        if (sdk >= 33 && contains(perms, "android.permission.READ_EXTERNAL_STORAGE")) {
            if (!contains(perms, "android.permission.READ_MEDIA_IMAGES")) {
                x2.\u6ca1\u6536\u732b\u62b1\u6795("android.permission.READ_MEDIA_IMAGES", pkg, uid);
            }
            if (!contains(perms, "android.permission.READ_MEDIA_VIDEO")) {
                x2.\u6ca1\u6536\u732b\u62b1\u6795("android.permission.READ_MEDIA_VIDEO", pkg, uid);
            }
            if (!contains(perms, "android.permission.READ_MEDIA_AUDIO")) {
                x2.\u6ca1\u6536\u732b\u62b1\u6795("android.permission.READ_MEDIA_AUDIO", pkg, uid);
            }
        }
        if (sdk >= 34 && contains(perms, "android.permission.READ_MEDIA_VISUAL_USER_SELECTED")) {
            x2.\u7830\u7830\u7830(userId, pi.applicationInfo.targetSdkVersion,
                    "android.permission.READ_MEDIA_VISUAL_USER_SELECTED", pkg);
            x2.\u6ca1\u6536\u732b\u62b1\u6795("android.permission.READ_MEDIA_VISUAL_USER_SELECTED", pkg, uid);
        }
    }

    public static void revokeAndroid14PlusMediaPerms(PackageInfo pi, String pkg, int userId) {
        if (Build.VERSION.SDK_INT < 34 || pi == null || pi.applicationInfo == null || pi.requestedPermissions == null) {
            return;
        }
        if (contains(pi.requestedPermissions, "android.permission.READ_MEDIA_VISUAL_USER_SELECTED")) {
            x2.\u597d\u997f\u5440(userId, pi.applicationInfo.targetSdkVersion,
                    "android.permission.READ_MEDIA_VISUAL_USER_SELECTED", pkg);
        }
    }

    public static byte adjustStoragePermFlags(byte flags, PackageInfo pi) {
        if (Build.VERSION.SDK_INT >= 34 && pi != null && pi.requestedPermissions != null) {
            if (contains(pi.requestedPermissions, "android.permission.READ_MEDIA_VISUAL_USER_SELECTED")) {
                return (byte) (flags | 3);
            }
        }
        return flags;
    }

    private static boolean contains(String[] arr, String target) {
        for (String s : arr) {
            if (target.equals(s)) {
                return true;
            }
        }
        return false;
    }
}
