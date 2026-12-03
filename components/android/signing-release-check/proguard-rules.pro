# Keep these native operations present for transform inspection; allow renaming.
# Harness-only rules: do not copy as blanket consumer keep rules into the app.
-keep,allowoptimization,allowobfuscation class com.imortal.auth.RegistrationDeviceKey { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.RegistrationDeviceKey$* { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.TransactionApprovalKey { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.TransactionApprovalKey$* { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.ChatTransactionBiometric { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.ChatTransactionBiometric$* { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativeSessionRecipient { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativeSessionRecipient$* { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.RecipientProofState { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativeSessionEnvelope { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.SessionProtection { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.SessionProtection$* { *; }

# Current login, registration, encrypted storage and renewal code must survive
# this inspection harness. Allow renaming; these are NOT consumer keep rules.
-keep,allowoptimization,allowobfuscation class com.imortal.auth.BiometricCredentialStore { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.BiometricCredentialStore$* { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativeSessionStoreProfile { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativeSessionActivation { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativeSessionActivation$* { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativeSessionReplacementEvidence { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativeSessionReplacementEvidence$* { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativePendingRecordEnvelope { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.SessionRecordEnvelope { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.DurableNativeSessionStore { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.DurableNativeSessionStore$* { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativeStoreTransactionGuard { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativeTradingWebView { *; }
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativeTradingWebView$* { *; }

# Public trading-reply validator: retain for inspection while allowing renaming.
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativeReplyPolicy { *; }

# Retain database policy for release inspection while allowing identifier renaming.
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativeSqliteConnectionPolicy { *; }

# Preserve bounded SQL query carrier in the inspection artifact; allow renaming.
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativeSqliteRecordQueries { *; }

# Shared one-shot activation cancellation gate, retained and renamed for inspection.
-keep,allowoptimization,allowobfuscation class com.imortal.auth.NativeActivationGate { *; }
