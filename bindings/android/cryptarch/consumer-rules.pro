# JNA looks up classes and fields by name at run time, and so does the generated binding.
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.** { public *; }
-keep class dev.cryptarch.** { *; }
-dontwarn java.awt.*
