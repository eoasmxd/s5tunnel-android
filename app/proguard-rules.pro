# 保留 gomobile 生成的 JNI 绑定类与回调接口。
# Keep gomobile-generated JNI bindings and callback interfaces.
-keep class s5core.** { *; }
-keep class go.** { *; }
-keepclassmembers class * implements s5core.StatusCallback {
    public void onStateChanged(boolean, java.lang.String, java.lang.String);
}
