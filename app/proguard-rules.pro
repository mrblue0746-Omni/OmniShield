# Keep AndroidViewModel constructors used via reflection by ViewModelProvider
-keep class * extends androidx.lifecycle.AndroidViewModel {
    public <init>(android.app.Application);
}

# Keep JNI entrypoints and callbacks invoked by libomnishield_tunnel.so
-keep class com.omnishield.app.tunnel.NativeTunnel { *; }
-keep interface com.omnishield.app.tunnel.NativeTunnel$Callback { *; }
-keep class * implements com.omnishield.app.tunnel.NativeTunnel$Callback { *; }
