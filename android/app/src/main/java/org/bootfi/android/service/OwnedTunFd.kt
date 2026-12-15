package org.bootfi.android.service

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Single-owner lifecycle tracker for an Android TUN `ParcelFileDescriptor` and its duplicated FD
 * handed to Rust (`B12`). Guarantees each descriptor is closed at most once across error paths.
 */
class OwnedTunFd<T>(
    originalPfd: T?,
    private val closeOriginal: (T) -> Unit,
    private val closeRawFd: (Int) -> Unit,
) {
    private val originalPfdRef = AtomicReference(originalPfd)
    private val originalClosed = AtomicBoolean(false)
    private val dupTransferredToRust = AtomicBoolean(false)
    private val unhandedDupFd = AtomicInteger(-1)

    fun attachDupBeforeNative(dupFd: Int) {
        if (dupFd >= 0) {
            val prev = unhandedDupFd.getAndSet(dupFd)
            if (prev >= 0 && prev != dupFd) {
                runCatching { closeRawFd(prev) }
            }
        }
    }

    fun markDupTransferredToRust() {
        dupTransferredToRust.set(true)
        unhandedDupFd.set(-1)
    }

    fun closeUnhandedDupOnFailure() {
        if (!dupTransferredToRust.get()) {
            val fd = unhandedDupFd.getAndSet(-1)
            if (fd >= 0) {
                runCatching { closeRawFd(fd) }
            }
        }
    }

    fun closeOriginalOnce() {
        if (originalClosed.compareAndSet(false, true)) {
            val handle = originalPfdRef.getAndSet(null)
            if (handle != null) {
                runCatching { closeOriginal(handle) }
            }
        }
    }

    fun closeAllOwned() {
        closeUnhandedDupOnFailure()
        closeOriginalOnce()
    }

    fun hasOpenOriginal(): Boolean = !originalClosed.get() && originalPfdRef.get() != null
    fun wasDupTransferred(): Boolean = dupTransferredToRust.get()
}
