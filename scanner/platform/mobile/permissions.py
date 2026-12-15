"""Android permission protection levels (subset of AOSP manifest).

Used to judge whether an exported component's permission guard is
meaningful: a ``signature``-level permission is a real boundary, a
``normal``-level one grants itself to any app (weak guard), and
``dangerous`` sits in between (user-consented at runtime).
"""

from __future__ import annotations

# name -> (protection_level, label)
NORMAL = "normal"
DANGEROUS = "dangerous"
SIGNATURE = "signature"
PRIVILEGED = "privileged"
UNKNOWN = "unknown"

PROTECTION_LEVELS: dict[str, str] = {
    # --- normal ---
    "android.permission.INTERNET": NORMAL,
    "android.permission.ACCESS_NETWORK_STATE": NORMAL,
    "android.permission.ACCESS_WIFI_STATE": NORMAL,
    "android.permission.VIBRATE": NORMAL,
    "android.permission.WAKE_LOCK": NORMAL,
    "android.permission.FOREGROUND_SERVICE": NORMAL,
    "android.permission.RECEIVE_BOOT_COMPLETED": NORMAL,
    "android.permission.MODIFY_AUDIO_SETTINGS": NORMAL,
    "android.permission.BLUETOOTH": NORMAL,
    "android.permission.BLUETOOTH_ADMIN": NORMAL,
    "android.permission.NFC": NORMAL,
    "android.permission.FLASHLIGHT": NORMAL,
    "android.permission.DISABLE_KEYGUARD": NORMAL,
    "android.permission.USE_FULL_SCREEN_INTENT": NORMAL,
    "android.permission.SCHEDULE_EXACT_ALARM": NORMAL,
    "com.google.android.providers.gsf.permission.READ_GSERVICES": NORMAL,
    # --- dangerous (runtime groups) ---
    "android.permission.READ_SMS": DANGEROUS,
    "android.permission.RECEIVE_SMS": DANGEROUS,
    "android.permission.SEND_SMS": DANGEROUS,
    "android.permission.CALL_PHONE": DANGEROUS,
    "android.permission.RECORD_AUDIO": DANGEROUS,
    "android.permission.CAMERA": DANGEROUS,
    "android.permission.ACCESS_FINE_LOCATION": DANGEROUS,
    "android.permission.ACCESS_COARSE_LOCATION": DANGEROUS,
    "android.permission.ACCESS_BACKGROUND_LOCATION": DANGEROUS,
    "android.permission.READ_CONTACTS": DANGEROUS,
    "android.permission.WRITE_CONTACTS": DANGEROUS,
    "android.permission.READ_CALL_LOG": DANGEROUS,
    "android.permission.WRITE_CALL_LOG": DANGEROUS,
    "android.permission.READ_PHONE_STATE": DANGEROUS,
    "android.permission.READ_PHONE_NUMBERS": DANGEROUS,
    "android.permission.PROCESS_OUTGOING_CALLS": DANGEROUS,
    "android.permission.ANSWER_PHONE_CALLS": DANGEROUS,
    "android.permission.READ_EXTERNAL_STORAGE": DANGEROUS,
    "android.permission.WRITE_EXTERNAL_STORAGE": DANGEROUS,
    "android.permission.READ_MEDIA_IMAGES": DANGEROUS,
    "android.permission.READ_MEDIA_VIDEO": DANGEROUS,
    "android.permission.READ_MEDIA_AUDIO": DANGEROUS,
    "android.permission.READ_MEDIA_VISUAL_USER_SELECTED": DANGEROUS,
    "android.permission.BODY_SENSORS": DANGEROUS,
    "android.permission.BODY_SENSORS_BACKGROUND": DANGEROUS,
    "android.permission.ACTIVITY_RECOGNITION": DANGEROUS,
    "android.permission.POST_NOTIFICATIONS": DANGEROUS,
    "android.permission.BLUETOOTH_CONNECT": DANGEROUS,
    "android.permission.BLUETOOTH_SCAN": DANGEROUS,
    "android.permission.BLUETOOTH_ADVERTISE": DANGEROUS,
    "android.permission.NEARBY_WIFI_DEVICES": DANGEROUS,
    "android.permission.USE_BIOMETRIC": DANGEROUS,
    "android.permission.USE_FINGERPRINT": DANGEROUS,
    "android.permission.GET_ACCOUNTS": DANGEROUS,
    "android.permission-group.SMS": DANGEROUS,
    # --- signature / signatureOrSystem ---
    "android.permission.BIND_DEVICE_ADMIN": SIGNATURE,
    "android.permission.BIND_ACCESSIBILITY_SERVICE": SIGNATURE,
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": SIGNATURE,
    "android.permission.SYSTEM_ALERT_WINDOW": SIGNATURE,
    "android.permission.WRITE_SETTINGS": SIGNATURE,
    "android.permission.REQUEST_INSTALL_PACKAGES": SIGNATURE,
    "android.permission.CAPTURE_AUDIO_OUTPUT": SIGNATURE,
    "android.permission.MOUNT_UNMOUNT_FILESYSTEMS": SIGNATURE,
    "android.permission.MANAGE_DOCUMENTS": SIGNATURE,
    "android.permission.READ_VOICEMAIL": SIGNATURE,
    "android.permission.BIND_INPUT_METHOD": SIGNATURE,
    "android.permission.BIND_WALLPAPER": SIGNATURE,
    "android.permission.BIND_VPN_SERVICE": SIGNATURE,
    "android.permission.BIND_CARRIER_SERVICES": SIGNATURE,
    "android.permission.REQUEST_COMPANION_PROFILE_WATCH": SIGNATURE,
    # --- privileged / signature|privileged platform ---
    "android.permission.INSTALL_PACKAGES": PRIVILEGED,
    "android.permission.DELETE_PACKAGES": PRIVILEGED,
    "android.permission.READ_LOGS": PRIVILEGED,
    "android.permission.WRITE_SECURE_SETTINGS": PRIVILEGED,
    "android.permission.MASTER_CLEAR": PRIVILEGED,
    "android.permission.SHUTDOWN": PRIVILEGED,
    "android.permission.BATTERY_STATS": PRIVILEGED,
    "android.permission.DEVICE_POWER": PRIVILEGED,
    "android.permission.WRITE_APN_SETTINGS": PRIVILEGED,
    "android.permission.UPDATE_DEVICE_STATS": PRIVILEGED,
    "android.permission.PACKAGE_USAGE_STATS": PRIVILEGED,
    "android.permission.BROADCAST_PACKAGE_REMOVED": PRIVILEGED,
    "android.permission.MANAGE_USERS": PRIVILEGED,
    "android.permission.CLEAR_APP_CACHE": PRIVILEGED,
    "android.permission.READ_INSTALL_SESSIONS": SIGNATURE,
}

# Permissions that only protect a component when another app holds the
# same signature; anything at/below dangerous is a weak guard.
_STRONG = {SIGNATURE, PRIVILEGED}


def protection_level(name: str) -> str:
    """Protection level for a permission name (UNKNOWN when unlisted).

    Custom permissions declared by the app itself are absent from the
    map; callers should treat UNKNOWN as weak unless the app defines
    its own via <permission android:protectionLevel=...>.
    """
    return PROTECTION_LEVELS.get((name or "").strip(), UNKNOWN)


def is_strong_guard(permission: str) -> bool:
    return protection_level(permission) in _STRONG
