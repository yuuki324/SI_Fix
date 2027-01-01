package rikka.storageisolation;

import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import java.util.Collections;
import rikka.storageisolation.server.e;

// Run in a separate VM with the test service and i0 before the patched server dex.
public final class StartupSmoke {
    public static void main(String[] args) throws Exception {
        Parcel registration = Parcel.obtain();
        e service = new e();
        ServerCompatFix.writeRegistration(registration, service);
        registration.setDataPosition(0);
        if (registration.readStrongBinder() != service) throw new AssertionError("legacy handle");
        IBinder limited = registration.readStrongBinder();
        registration.recycle();
        if (limited == null || limited == service) throw new AssertionError("limited handle");
        for (boolean allowed : new boolean[]{false, true, false}) {
            i0.\u6ca1\u6536\u732b\u62b1\u6795 = allowed
                    ? Collections.singleton(Binder.getCallingUid()) : Collections.emptySet();
            for (int code : new int[]{1, 56, 10000, 10001, 10002, 10005, 20001, IBinder.INTERFACE_TRANSACTION}) {
                Parcel req = Parcel.obtain(), rep = Parcel.obtain();
                service.last = -1;
                boolean ok = limited.transact(code, req, rep, 0);
                boolean expected = allowed && (code == 10000 || code == 10002 || code == 10005);
                if (expected != ok || service.last != (expected ? code : -1)) throw new AssertionError(code);
                req.recycle();
                rep.recycle();
            }
        }
        System.out.println("PASS startup allowlist, UID removal and local dispatch");
    }
}
