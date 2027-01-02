package org.bootfi.android.data

import android.content.pm.PackageManager

/**
 * Curated catalog and conservative package-prefix matcher for banking, fintech, payment, and
 * government apps that commonly reject active VPN interfaces (`TRANSPORT_VPN` / `tun0`).
 */
object BankingAppsCatalog {
    val KNOWN_BANKING_PACKAGES: Set<String> = linkedSetOf(
        // Sber / SBOL / ecosystem
        "ru.sberbankmobile",
        "ru.sberbank.mobile",
        "ru.sberbank.sberbankid",
        "ru.sberbank.spasibo",
        "ru.sberbank.sbol",
        "com.sberbank.online",
        // T-Bank / Tinkoff
        "com.idamob.tinkoff.android",
        "ru.tbank.mobile",
        "ru.tinkoff.mvno",
        "ru.tinkoff.investing",
        "ru.tinkoff.sme",
        "ru.tinkoff.go",
        // Alfa-Bank
        "ru.alfabank.mobile.android",
        "ru.alfabank.oavdo.amc",
        "ru.alfabank.corp",
        "ru.alfadirect.app",
        // VTB
        "ru.vtb24.mobilebanking.android",
        "ru.vtb.invest",
        "ru.vtb.online",
        "ru.vtb.business",
        // Gazprombank, Raiffeisen, Sovcombank, Pochta Bank, MTS, Ozon, Yandex
        "ru.gazprombank.android.mobilebank.app",
        "ru.raiffeisennews",
        "ru.raiffeisen.rmobile",
        "ru.sovcomcard.halva.v1",
        "ru.letobank.Prometheus",
        "ru.mts.money",
        "ru.ozon.fintech.finance",
        "com.yandex.bank",
        "com.yandex.pay",
        // Other major RU/CIS banks
        "logo.com.mbanking",
        "ru.rshb.dbo",
        "ru.rosbank.android",
        "ru.otpbank.mobile",
        "ru.uralsib.mobile",
        "ru.homecredit.mycredit",
        "ru.rsb.mobile",
        "ru.akbars.mobile",
        "ru.mkb.mobile",
        "ru.open.banking",
        "com.bifit.mobile.private.bspb",
        "ru.rencredit.mobile",
        "ru.pochta.bank",
        "ru.psb.business",
        "ru.tochka.bank",
        "ru.modulebank.app",
        "kz.kaspi.mobile",
        "kz.homecredit.mobile",
        // SBP / Mir Pay / Government / Tax
        "ru.nspk.sbpay",
        "ru.nspk.mirpay",
        "ru.rostel",
        "ru.gosuslugi.pos",
        "ru.gosuslugi.culture",
        "ru.gosuslugi.auto",
        "ru.nalog.lkfl",
        "ru.nalog.lknpd",
    )

    private val BANKING_PREFIXES: List<String> = listOf(
        "ru.sberbank",
        "com.sberbank",
        "ru.vtb",
        "ru.alfabank",
        "com.idamob.tinkoff",
        "ru.tbank",
        "ru.tinkoff",
        "ru.gazprombank",
        "ru.raiffeisen",
        "ru.sovcomcard",
        "ru.nspk.",
        "ru.rostel",
        "ru.gosuslugi.",
        "ru.nalog.",
    )

    fun normalizePackage(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.length !in 3..180) return null
        if (!trimmed.contains('.')) return null
        if (trimmed.any { !(it.isLetterOrDigit() || it == '.' || it == '_') }) return null
        return trimmed
    }

    fun isLikelyBankingPackage(pkg: String): Boolean {
        val norm = pkg.trim()
        if (norm.isEmpty()) return false
        if (norm in KNOWN_BANKING_PACKAGES) return true
        val lower = norm.lowercase()
        return BANKING_PREFIXES.any { lower.startsWith(it) }
    }

    fun isBankingPackage(pkg: String, customPackages: Set<String> = emptySet()): Boolean {
        val norm = pkg.trim()
        if (norm.isEmpty()) return false
        return norm in customPackages || isLikelyBankingPackage(norm)
    }

    /**
     * Resolves installed banking/gov packages (catalog + prefix heuristic + user-added clones).
     * Only packages actually installed on the device are returned so `VpnService.Builder` never fails.
     */
    fun resolveInstalledBankingPackages(
        pm: PackageManager,
        customPackages: Set<String> = emptySet(),
        ownPackage: String = "",
    ): Set<String> {
        val out = linkedSetOf<String>()
        val candidates = runCatching {
            @Suppress("DEPRECATION")
            pm.getInstalledApplications(0)
        }.getOrDefault(emptyList())
        for (app in candidates) {
            val pkg = app.packageName ?: continue
            if (pkg == ownPackage) continue
            if (isBankingPackage(pkg, customPackages)) {
                out += pkg
            }
        }
        for (custom in customPackages) {
            val norm = normalizePackage(custom) ?: continue
            if (norm == ownPackage) continue
            if (runCatching { pm.getPackageInfo(norm, 0) }.isSuccess) {
                out += norm
            }
        }
        return out
    }
}
