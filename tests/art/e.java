package rikka.storageisolation.server;

import android.os.Binder;
import android.os.Parcel;

// Test double for the service. No framework service is contacted.
public final class e extends Binder {
    public int last;
    public boolean onTransact(int code, Parcel data, Parcel reply, int flags) {
        last = code;
        return true;
    }
}
