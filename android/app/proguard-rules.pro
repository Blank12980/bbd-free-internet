-keep class org.bootfi.android.nativebridge.NativeEngine { *; }
-keep class org.bootfi.android.nativebridge.NativeCallbacks { *; }
-keep class * implements org.bootfi.android.nativebridge.NativeCallbacks { *; }
-keepclassmembers class org.bootfi.android.nativebridge.NativeCallbacks {
    boolean protectSocket(int);
    int getConnectionOwnerUid(int, java.lang.String, int, java.lang.String, int);
    java.lang.String getPackageForUid(int);
    void onEngineEvent(java.lang.String);
}

# Preserve kotlinx.serialization metadata, companions, and polymorphic serializers under R8 full mode.
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod,RuntimeVisibleAnnotations
-keepclassmembers class org.bootfi.android.model.** {
    *** Companion;
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class org.bootfi.android.model.**$$serializer { *; }
-keep,includedescriptorclasses class org.bootfi.android.model.** { *; }
-keepclassmembers class org.bootfi.android.data.** {
    *** Companion;
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class org.bootfi.android.data.**$$serializer { *; }
-if @kotlinx.serialization.Serializable class **
-keepclassmembers class <1> {
    static <1>$Companion Companion;
}

# Optional drop-in URnetworkSdk.aar (not bundled in default repo/CI builds).
-dontwarn com.bringyour.sdk.**
