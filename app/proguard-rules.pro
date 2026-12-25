# Keep core engine classes and data models safe under R8 minification
-keep class com.omnishield.app.core.** { *; }
-keep class com.omnishield.app.data.** { *; }
-keep class * extends androidx.lifecycle.AndroidViewModel {
    public <init>(android.app.Application);
}
