# Consuming release applications must enable R8. Do not keep whole auth classes:
# their private implementation names remain eligible for obfuscation.
-keepattributes Signature,InnerClasses,EnclosingMethod,*Annotation*
# Only annotated JavaScript entry-point names are part of the external protocol.
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}
