# Keep AndroidViewModel constructors used via reflection by ViewModelProvider
-keep class * extends androidx.lifecycle.AndroidViewModel {
    public <init>(android.app.Application);
}
