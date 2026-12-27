package org.bootfi.android.data

import org.bootfi.android.ui.theme.ColorBlindMode

/**
 * Lightweight UI preference storage kept separate from ProfileRepository to respect
 * file-size modularity and keep pure UI preferences independent of VPN profile schemas.
 */
class UiPreferencesStore(private val storage: ProfileStorage) {
    fun getColorBlindMode(): ColorBlindMode =
        ColorBlindMode.fromId(storage.getString(KEY_COLOR_BLIND_MODE))

    fun setColorBlindMode(mode: ColorBlindMode) {
        storage.putString(KEY_COLOR_BLIND_MODE, mode.id)
    }

    /** Informational date popups are ON by default and user-toggleable. */
    fun isInfoCalendarEnabled(): Boolean =
        storage.getBoolean(KEY_INFO_CALENDAR_ENABLED, true)

    fun setInfoCalendarEnabled(enabled: Boolean) {
        storage.putBoolean(KEY_INFO_CALENDAR_ENABLED, enabled)
    }

    fun getLastSeenHolidayGreetingKey(): String? =
        storage.getString(KEY_SEEN_HOLIDAY_GREETING)?.takeIf { it.isNotBlank() }

    fun setLastSeenHolidayGreetingKey(key: String) {
        storage.putString(KEY_SEEN_HOLIDAY_GREETING, key)
    }

    fun getLastSeenInfoDateKey(): String? =
        storage.getString(KEY_SEEN_INFO_DATE)?.takeIf { it.isNotBlank() }

    fun setLastSeenInfoDateKey(key: String) {
        storage.putString(KEY_SEEN_INFO_DATE, key)
    }

    companion object {
        const val KEY_COLOR_BLIND_MODE = "ui_color_blind_mode_v1"
        const val KEY_INFO_CALENDAR_ENABLED = "info_calendar_enabled_v1"
        const val KEY_SEEN_HOLIDAY_GREETING = "seen_holiday_greeting_key_v1"
        const val KEY_SEEN_INFO_DATE = "seen_info_date_key_v1"
    }
}
