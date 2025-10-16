rule Android_TeaBot_DynamicLoad_Heuristic {
  meta:
    author = "Daniel Londono B"
    date = "2025-10-13"
    note  = "Broadened DEX versions & loader variants. Tighter condition and filesize guard."

  strings:
    $dex = /dex\x0a0(35|37|38|39|40|41)\x00/

    $acc_svc     = "android/accessibilityservice/AccessibilityService" ascii
    $acc_evt     = "android/view/accessibility/AccessibilityEvent" ascii
    $acc_bnd_svc = "android.permission.BIND_ACCESSIBILITY_SERVICE" ascii
    $sys_alert   = "android.permission.SYSTEM_ALERT_WINDOW" ascii

    $ldr_dex   = "dalvik/system/DexClassLoader" ascii
    $ldr_path  = "dalvik/system/PathClassLoader" ascii
    $ldr_base  = "dalvik/system/BaseDexClassLoader" ascii
    $ldr_mem   = "dalvik/system/InMemoryDexClassLoader" ascii

    $ld_class  = "loadClass" ascii

    $cap_mpm     = "android/media/projection/MediaProjectionManager" ascii
    $cap_vd      = "android/hardware/display/VirtualDisplay" ascii
    $cap_img_rdr = "android/media/ImageReader" ascii
    $cap_sms     = "android/telephony/SmsMessage" ascii
    $cap_cpb_mgr = "android/content/ClipboardManager" ascii
    $cap_acc_mgr = "android/accounts/AccountManager" ascii
    $cap_wv      = "android/webkit/WebView" ascii
    $cap_jsi     = "addJavascriptInterface" ascii

    $pkg_slash = "com/zzvk/elxxjqz" ascii
    $pkg_dot   = "com.zzvk.elxxjqz" ascii

  condition:
    filesize < 100MB and
    $dex and
    ( ($acc_svc or $acc_evt) and $acc_bnd_svc and $sys_alert ) and
    ( 1 of ($ldr_*) and $ld_class ) and
    2 of ($cap_mpm, $cap_vd, $cap_img_rdr, $cap_sms, $cap_cpb_mgr, $cap_acc_mgr, $cap_wv, $cap_jsi) and
    ( $pkg_slash or $pkg_dot )
}
