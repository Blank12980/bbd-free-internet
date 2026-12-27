package org.bootfi.android.service

import android.os.SystemClock
import kotlinx.serialization.encodeToString
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagRequestDto
import org.bootfi.android.nativebridge.NativeCallbacks
import org.bootfi.android.nativebridge.NativeEngine
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock

/** The JNI cancellation handle is process-wide. Serialize callers on their IO workers. */
internal class DiagnosticSession {
    fun cancel() = synchronized(ownership) {
        if (active === this) NativeEngine.nativeCancelDiagnostics()
    }

    fun run(
        request: AvailabilityDiagRequestDto,
        secrets: String,
        callbacks: NativeCallbacks,
        pluginsJson: String? = null,
        current: () -> Boolean,
    ): String {
        fun stopped(reason: String) = BootfiJson.encodeToString(AvailabilityDiagReportDto(mode = request.mode, error = reason))
        val deadlineMs = SystemClock.elapsedRealtime() + LOCK_TIMEOUT_MS
        var locked = false
        while (!locked) {
            if (!current()) return stopped("cancelled")
            val remaining = deadlineMs - SystemClock.elapsedRealtime()
            if (remaining <= 0L) return stopped("diagnostics_busy")
            locked = gate.tryLock(minOf(LOCK_POLL_MS, remaining), TimeUnit.MILLISECONDS)
        }
        try {
            if (!current()) return stopped("cancelled")
            val selected = ProbeLimits.shared.select(request, null, SystemClock.elapsedRealtime())
                ?: return stopped("no_selected_targets")
            val cancelledBeforeRun = synchronized(ownership) {
                if (!current()) {
                    true
                } else {
                    active = this
                    false
                }
            }
            if (cancelledBeforeRun) return stopped("cancelled")
            val raw = try {
                if (!pluginsJson.isNullOrBlank()) {
                    NativeEngine.nativeRunDiagnosticsWithPlugins(
                        BootfiJson.encodeToString(selected),
                        secrets,
                        pluginsJson,
                        callbacks,
                    )
                } else {
                    NativeEngine.nativeRunDiagnosticsWithSecrets(
                        BootfiJson.encodeToString(selected),
                        secrets,
                        callbacks,
                    )
                }
            } finally {
                synchronized(ownership) { active = null }
            }
            val report = runCatching { BootfiJson.decodeFromString<AvailabilityDiagReportDto>(raw) }
                .getOrNull() ?: return stopped("invalid_report")
            ProbeLimits.shared.observe(report, SystemClock.elapsedRealtime(), System.currentTimeMillis())
            return raw
        } finally {
            synchronized(ownership) { active = null }
            gate.unlock()
        }
    }

    companion object {
        private const val LOCK_TIMEOUT_MS = 30_000L
        private const val LOCK_POLL_MS = 250L
        private val gate = ReentrantLock(true)
        private val ownership = Any()
        private var active: DiagnosticSession? = null
    }
}
