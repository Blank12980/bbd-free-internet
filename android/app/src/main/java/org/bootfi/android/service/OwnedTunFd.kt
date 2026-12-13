package org.bootfi.android.service

import java.util.concurrent.atomic.AtomicBoolean

/**
 * Single-owner lifecycle tracker for an Android TUN `ParcelFileDescriptor` and its duplicated FD
 * handed to Rust (`B12`). Guarantees each descriptor is closed at most once across error paths.
 */
class OwnedTunFd<T>(
    private var originalPfd: T?,
    private val closeOriginal: (T) -> Unit,
    private val closeRawFd: (Int) -> Unit,
) {
    private val originalClosed = AtomicBoolean(false)
    private val dupTransferredToRust = AtomicBoolean(false)
    private var unhandedDupFd: Int = -1

    fun attachDupBeforeNative(dupFd: Int) {
        if (dupFd >= 0) {
            unhandedDupFd = dupFd
        }
    }

    fun markDupTransferredToRust() {
        dupTransferredToRust.set(true)
        unhandedDupFd = -1
    }

    fun closeUnhandedDupOnFailure() {
        if (!dupTransferredToRust.get() && unhandedDupFd >= 0) {
            val fd = unhandedDupFd
            unhandedDupFd = -1
            runCatching { closeRawFd(fd) }
        }
    }

    fun closeOriginalOnce() {
        if (originalClosed.compareAndSet(false, true)) {
            val handle = originalPfd
            originalPfd = null
            if (handle != null) {
                runCatching { closeOriginal(handle) }
            }
        }
    }

    fun closeAllOwned() {
        closeUnhandedDupOnFailure()
        closeOriginalOnce()
    }

    fun hasOpenOriginal(): Boolean = !originalClosed.get() && originalPfd != null
    fun wasDupTransferred(): Boolean = dupTransferredToRust.get()
}
