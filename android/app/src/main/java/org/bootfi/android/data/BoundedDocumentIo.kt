package org.bootfi.android.data

import android.content.ContentResolver
import android.net.Uri
import android.os.CancellationSignal
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

sealed class DocumentReadResult {
    data class Success(val text: String, val byteCount: Int) : DocumentReadResult()
    data class TooLarge(val maxBytes: Int) : DocumentReadResult()
    data object InvalidUtf8 : DocumentReadResult()
    data object Cancelled : DocumentReadResult()
    data class IoError(val code: String) : DocumentReadResult()
}

/**
 * Bounded stream and SAF document reader/writer that never trusts Content-Length or file metadata,
 * rejects invalid UTF-8 and excessive JSON depth, and never embeds raw URIs in error messages.
 */
object BoundedDocumentIo {
    const val MAX_IMPORT_TEXT_BYTES = 256 * 1024
    const val MAX_PROFILE_JSON_BYTES = 512 * 1024
    const val MAX_DIAG_REPORT_BYTES = 64 * 1024
    const val MAX_JSON_DEPTH = 16
    const val MAX_NODES = 64
    const val MAX_APP_RULES = 1024

    fun readBoundedUtf8(
        input: InputStream,
        maxBytes: Int,
        isCancelled: () -> Boolean = { false },
    ): DocumentReadResult {
        if (maxBytes <= 0) return DocumentReadResult.TooLarge(0)
        return try {
            val out = ByteArrayOutputStream(minOf(maxBytes, 8192))
            val buf = ByteArray(4096)
            var total = 0
            while (true) {
                if (isCancelled()) return DocumentReadResult.Cancelled
                val remaining = (maxBytes + 1) - total
                if (remaining <= 0) break
                val toRead = minOf(buf.size, remaining)
                val n = input.read(buf, 0, toRead)
                if (n < 0) break
                if (n == 0) continue
                total += n
                if (total > maxBytes) {
                    return DocumentReadResult.TooLarge(maxBytes)
                }
                out.write(buf, 0, n)
            }
            if (isCancelled()) return DocumentReadResult.Cancelled
            val bytes = out.toByteArray()
            val decoder = Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            val decoded = try {
                decoder.decode(ByteBuffer.wrap(bytes)).toString()
            } catch (_: Exception) {
                return DocumentReadResult.InvalidUtf8
            }
            DocumentReadResult.Success(text = decoded, byteCount = bytes.size)
        } catch (_: SecurityException) {
            DocumentReadResult.IoError("permission_denied")
        } catch (_: Exception) {
            DocumentReadResult.IoError("io_read_failed")
        }
    }

    fun readFromUri(
        contentResolver: ContentResolver,
        uri: Uri,
        maxBytes: Int,
        cancellationSignal: CancellationSignal? = null,
        isCancelled: () -> Boolean = { cancellationSignal?.isCanceled == true },
    ): DocumentReadResult {
        return try {
            if (isCancelled()) return DocumentReadResult.Cancelled
            val stream = contentResolver.openInputStream(uri)
                ?: return DocumentReadResult.IoError("document_unopenable")
            stream.use { input ->
                readBoundedUtf8(input, maxBytes, isCancelled)
            }
        } catch (_: SecurityException) {
            DocumentReadResult.IoError("permission_denied")
        } catch (_: Exception) {
            DocumentReadResult.IoError("io_read_failed")
        }
    }

    fun writeUtf8ToUri(
        contentResolver: ContentResolver,
        uri: Uri,
        text: String,
    ): Result<Int> {
        val bytes = text.toByteArray(Charsets.UTF_8)
        return try {
            val stream = contentResolver.openOutputStream(uri, "wt")
                ?: return Result.failure(IllegalStateException("document_unopenable"))
            stream.use { out ->
                out.write(bytes)
                out.flush()
            }
            Result.success(bytes.size)
        } catch (_: SecurityException) {
            Result.failure(IllegalStateException("permission_denied"))
        } catch (_: Exception) {
            Result.failure(IllegalStateException("io_write_failed"))
        }
    }

    fun validateJsonObjectBounded(
        rawJson: String,
        maxBytes: Int,
        maxDepth: Int = MAX_JSON_DEPTH,
    ): Result<JsonObject> {
        val utf8Bytes = rawJson.toByteArray(Charsets.UTF_8)
        if (utf8Bytes.size > maxBytes) {
            return Result.failure(IllegalArgumentException("document_too_large"))
        }
        if (exceedsRawJsonDepth(rawJson, maxDepth)) {
            return Result.failure(IllegalArgumentException("json_too_deep"))
        }
        val parsed = runCatching { BootfiJson.parseToJsonElement(rawJson) }
            .getOrElse { return Result.failure(IllegalArgumentException("invalid_json")) }
        val obj = parsed as? JsonObject
            ?: return Result.failure(IllegalArgumentException("json_root_not_object"))
        if (measureJsonDepth(obj, limit = maxDepth + 1) > maxDepth) {
            return Result.failure(IllegalArgumentException("json_too_deep"))
        }
        return Result.success(obj)
    }

    /** Iterative bracket/brace depth check executed before allocating/recursing in the JSON parser. */
    private fun exceedsRawJsonDepth(raw: String, maxDepth: Int): Boolean {
        var depth = 0
        var inString = false
        var escaped = false
        for (ch in raw) {
            if (inString) {
                if (escaped) {
                    escaped = false
                } else if (ch == '\\') {
                    escaped = true
                } else if (ch == '"') {
                    inString = false
                }
                continue
            }
            when (ch) {
                '"' -> inString = true
                '{', '[' -> {
                    depth++
                    if (depth > maxDepth) return true
                }
                '}', ']' -> if (depth > 0) depth--
            }
        }
        return false
    }

    private fun measureJsonDepth(el: JsonElement, limit: Int, current: Int = 1): Int {
        if (current >= limit) return current
        return when (el) {
            is JsonObject -> {
                var maxD = current
                for (v in el.values) {
                    val d = measureJsonDepth(v, limit, current + 1)
                    if (d > maxD) maxD = d
                    if (maxD >= limit) return maxD
                }
                maxD
            }
            is JsonArray -> {
                var maxD = current
                for (v in el) {
                    val d = measureJsonDepth(v, limit, current + 1)
                    if (d > maxD) maxD = d
                    if (maxD >= limit) return maxD
                }
                maxD
            }
            else -> current
        }
    }
}
