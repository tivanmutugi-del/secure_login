[app]
title = Secure Login
package.name = securelogin
package.domain = org.tivan
source.dir = .
source.include_exts = py,png,jpg,kv,atlas
version = 0.1
requirements = python3,kivy
orientation = portrait
fullscreen = 0
android.archs = arm64-v8a
android.minapi = 24
android.api = 33
android.ndk = 25b
android.accept_sdk_license = True
android.build_tools_version = 33.0.2
android.release_artifact = apk
p4a.branch = v2024.01.21
android.permissions = INTERNET,POST_NOTIFICATIONS,CAMERA,RECORD_AUDIO,READ_MEDIA_IMAGES,ACCESS_FINE_LOCATION,ACCESS_COARSE_LOCATION,VIBRATE,WAKE_LOCK
[buildozer]
log_level = 2
warn_on_root = 1
