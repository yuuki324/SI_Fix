package rikka.storageisolation;

import android.os.Binder;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import java.lang.reflect.Field;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

// Run under app_process as shell with the patched main.dex on the class path.
// Uses only in-process Binder objects. Never sends a transaction to the system vold.
public final class ArtSmoke {
    static void require(boolean ok, String detail) {
        if (!ok) throw new AssertionError(detail);
    }

    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws Exception {
        Class<?> am = Class.forName("rikka.storageisolation.a1");
        Set<Integer> isolated = (Set<Integer>) am.getField("a").get(null);
        int uid = Binder.getCallingUid();
        if (uid == 0) {
            testServiceRegistration(am);
            return;
        }
        require(uid == 2000, "run as adb shell");
        isolated.add(uid);
        Binder admin = new Binder(), startup = new Binder();
        Parcel reg = Parcel.obtain();
        reg.writeStrongBinder(startup);
        reg.setDataPosition(0);
        CompatFix.registerServiceBinder(admin, reg);
        reg.recycle();
        ((AtomicBoolean) am.getField("b").get(null)).set(true);
        for (int n = 0; n < 3; n++) {
            Parcel req = Parcel.obtain(), rep = Parcel.obtain();
            req.writeInterfaceToken("android.app.IActivityManager");
            req.writeInt(2);
            req.setDataPosition(0);
            boolean accepted = CompatFix.preCheckSrBinder(req);
            require(accepted == (n < 2), "handshake " + n);
            if (accepted) {
                require((boolean) am.getMethod("a", Parcel.class, Parcel.class).invoke(null, req, rep), "dispatch");
                rep.setDataPosition(0);
                rep.readException();
                require(rep.readStrongBinder() == startup, "unexpected management handle");
            }
            req.recycle();
            rep.recycle();
        }
        System.out.println("PASS limited registration and handshake budget");
        for (String mode : new String[]{"r", "w", "wt", "wa", "rw", "rwt"}) {
            int bits = ParcelFileDescriptor.parseMode(mode);
            boolean write = (bits & (ParcelFileDescriptor.MODE_WRITE_ONLY | ParcelFileDescriptor.MODE_TRUNCATE)) != 0;
            require(write == !"r".equals(mode), mode);
            System.out.println(mode + " flags=" + Integer.toHexString(bits));
        }
        Class<?> vold = Class.forName("android.os.IVold$Stub");
        for (String name : new String[]{"remountAppStorageDirs", "unmountAppStorageDirs"}) {
            Field field;
            try {
                field = vold.getDeclaredField("TRANSACTION_" + name);
            } catch (NoSuchFieldException missing) {
                System.out.println("SKIP missing platform transaction " + name);
                continue;
            }
            field.setAccessible(true);
            int code = field.getInt(null);
            for (int caller : new int[]{uid, uid + 1}) {
                Parcel data = Parcel.obtain(), reply = Parcel.obtain();
                data.writeInterfaceToken("android.os.IVold");
                data.writeInt(caller);
                data.writeInt(Binder.getCallingPid());
                data.writeStringArray(new String[]{"test"});
                int pos = data.dataPosition();
                boolean handled = CompatFix.interceptVoldAppStorageDirs(code, data, reply);
                require(handled == (caller == uid) && data.dataPosition() == pos, name);
                if (handled) {
                    require(reply.dataPosition() == 0, "reply cursor");
                    reply.readException();
                } else require(reply.dataSize() == 0, "forwarded reply");
                data.recycle();
                reply.recycle();
            }
            System.out.println("PASS " + name + " tx=" + code);
        }
    }

    // Exercise the actual patched action-1 branch locally in a disposable emulator.
    private static void testServiceRegistration(Class<?> am) throws Exception {
        Field limited = CompatFix.class.getDeclaredField("sStartupBinder");
        limited.setAccessible(true);
        for (boolean legacy : new boolean[]{true, false}) {
            Binder admin = new Binder(), startup = new Binder();
            Parcel data = Parcel.obtain(), reply = Parcel.obtain();
            data.writeInterfaceToken("android.app.IActivityManager");
            data.writeInt(1);
            data.writeStrongBinder(admin);
            if (!legacy) data.writeStrongBinder(startup);
            data.setDataPosition(0);
            require(CompatFix.preCheckSrBinder(data), "registration rejected");
            require((boolean) am.getMethod("a", Parcel.class, Parcel.class).invoke(null, data, reply), "register");
            reply.setDataPosition(0);
            reply.readException();
            require(am.getField("c").get(null) == admin, "management binder mismatch");
            require(limited.get(null) == (legacy ? admin : startup), "startup binder mismatch");
            data.recycle();
            reply.recycle();
        }
        System.out.println("PASS legacy and extended registration through patched action 1");
    }
}
