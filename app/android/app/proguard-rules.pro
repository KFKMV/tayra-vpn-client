# gomobile (tayra-core.aar): Go вызывает эти классы через JNI по именам, R8 не должен их удалять или переименовывать.
-keep class go.** { *; }
-keep class com.tayravpn.core.** { *; }
