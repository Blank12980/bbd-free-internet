package org.bootfi.android.data

import android.content.Context
import android.content.res.Configuration
import android.os.LocaleList
import java.util.Locale

enum class AppLanguage(val code: String) {
    SYSTEM("system"),
    RU("ru"),
    EN("en");

    companion object {
        fun fromCode(raw: String?): AppLanguage =
            entries.firstOrNull { it.code.equals(raw, ignoreCase = true) } ?: SYSTEM
    }
}

object BootfiLocaleHelper {
    private const val PREFS_NAME = "bootfi_profiles"
    private const val KEY_APP_LANGUAGE = "ui_language_v1"

    fun readPersistedLanguage(context: Context): AppLanguage {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return AppLanguage.fromCode(prefs.getString(KEY_APP_LANGUAGE, AppLanguage.SYSTEM.code))
    }

    fun wrapContext(base: Context, lang: AppLanguage): Context {
        if (lang == AppLanguage.SYSTEM) {
            return base
        }
        val targetLocale = Locale(lang.code)
        val config = Configuration(base.resources.configuration)
        config.setLocales(LocaleList(targetLocale))
        return base.createConfigurationContext(config)
    }

    fun wrapContextFromPrefs(base: Context): Context =
        wrapContext(base, readPersistedLanguage(base))
}
