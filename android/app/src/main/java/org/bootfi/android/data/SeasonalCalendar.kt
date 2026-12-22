package org.bootfi.android.data

import java.net.HttpURLConnection
import java.net.URL
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit

enum class SeasonalThemeId(
    val id: String,
    val accentHex: String?,
    val emoji: String,
    val nameRu: String,
    val nameEn: String,
    val windowLabelRu: String,
    val windowLabelEn: String,
    val greetingRu: String,
    val greetingEn: String,
    val peakFactRu: String,
    val peakFactEn: String,
) {
    NONE(
        id = "none",
        accentHex = null,
        emoji = "◐",
        nameRu = "Обычный M3",
        nameEn = "Standard M3",
        windowLabelRu = "Вне праздников",
        windowLabelEn = "Outside holidays",
        greetingRu = "",
        greetingEn = "",
        peakFactRu = "",
        peakFactEn = "",
    ),
    NEW_YEAR(
        id = "newyear",
        accentHex = "#38BDF8",
        emoji = "🎄",
        nameRu = "Новый год",
        nameEn = "New Year",
        windowLabelRu = "25 дек – 7 янв (±7д)",
        windowLabelEn = "Dec 25 – Jan 7 (±7d)",
        greetingRu = "С Новым годом! Пусть трафик летит без задержек",
        greetingEn = "Happy New Year! Wishing you low-latency connections",
        peakFactRu = "1 января 1983 года ARPANET официально перешёл с протокола NCP на TCP/IP — эта дата считается днём рождения современного Интернета.",
        peakFactEn = "On January 1, 1983, ARPANET officially switched from NCP to TCP/IP — widely considered the birthday of the modern Internet.",
    ),
    HALLOWEEN(
        id = "halloween",
        accentHex = "#F97316",
        emoji = "🎃",
        nameRu = "Хэллоуин",
        nameEn = "Halloween",
        windowLabelRu = "25 окт – 2 ноя",
        windowLabelEn = "Oct 25 – Nov 2",
        greetingRu = "Отгоняем злые DPI-призраки…",
        greetingEn = "Warding off DPI ghosts…",
        peakFactRu = "31 октября 2008 года опубликован whitepaper P2P-сети Bitcoin, а в 1988 году червь Морриса привёл к созданию первого CERT.",
        peakFactEn = "On October 31, 2008, the Bitcoin P2P whitepaper was published; in 1988, the Morris worm led to the creation of the first CERT.",
    ),
    SPRING(
        id = "spring",
        accentHex = "#EC4899",
        emoji = "🌸",
        nameRu = "Весна / 8 Марта",
        nameEn = "Spring / March 8",
        windowLabelRu = "6 мар – 10 мар",
        windowLabelEn = "Mar 6 – Mar 10",
        greetingRu = "Весеннего настроения и лёгкого коннекта",
        greetingEn = "Wishing you a bright spring and smooth routing",
        peakFactRu = "Ада Лавлейс написала первый алгоритм (1843), Грейс Хоппер создала первый компилятор, а Хеди Ламарр запатентовала основу Wi-Fi и Bluetooth.",
        peakFactEn = "Ada Lovelace wrote the first algorithm (1843), Grace Hopper created the first compiler, and Hedy Lamarr patented frequency-hopping behind Wi-Fi and Bluetooth.",
    ),
    APRIL_FOOLS(
        id = "april_fools",
        accentHex = "#F59E0B",
        emoji = "🃏",
        nameRu = "1 Апреля",
        nameEn = "April Fools",
        windowLabelRu = "1 апр",
        windowLabelEn = "Apr 1",
        greetingRu = "Режим голубиной почты RFC 1149 · 14400 бод",
        greetingEn = "IP over Avian Carriers RFC 1149 mode",
        peakFactRu = "1 апреля 1990 года IETF опубликовала шуточный стандарт RFC 1149 — IP поверх почтовых голубей; в 2001 году его успешно проверили в Бергене.",
        peakFactEn = "On April 1, 1990, the IETF published RFC 1149 — IP over Avian Carriers; engineers actually tested it with real pigeons in Bergen in 2001.",
    ),
    CODER_DAY(
        id = "coder_day",
        accentHex = "#10B981",
        emoji = "💻",
        nameRu = "День прогр. 0x100",
        nameEn = "Programmer Day 0x100",
        windowLabelRu = "256-й день года",
        windowLabelEn = "Day 256 of year",
        greetingRu = "0x100: все пакеты свободны и проверены",
        greetingEn = "0x100: every byte accounted for",
        peakFactRu = "256 = 2⁸ — число всех значений одного байта, основа адресации, ASCII/UTF-8 и сетевых заголовков.",
        peakFactEn = "256 = 2⁸ — the number of distinct values representable in one byte, foundational to addressing, UTF-8, and packet headers.",
    );

    fun displayName(isRussian: Boolean): String = if (isRussian) nameRu else nameEn
    fun windowLabel(isRussian: Boolean): String = if (isRussian) windowLabelRu else windowLabelEn
    fun greeting(isRussian: Boolean): String = if (isRussian) greetingRu else greetingEn
    fun peakFact(isRussian: Boolean): String = if (isRussian) peakFactRu else peakFactEn
}

enum class DateTimeSource {
    NETWORK_HTTP_DATE,
    DEVICE_CLOCK,
}

enum class TechHistoryCategory(val labelRu: String, val labelEn: String) {
    INTERNET("Интернет", "Internet"),
    COMPUTERS("Компьютеры", "Computers"),
    OPEN_SOURCE("Open Source", "Open Source");

    fun label(isRussian: Boolean): String = if (isRussian) labelRu else labelEn
}

data class TechHistoryEvent(
    val month: Int,
    val day: Int,
    val year: Int,
    val category: TechHistoryCategory,
    val titleRu: String,
    val titleEn: String,
    val factRu: String,
    val factEn: String,
    val isDay256: Boolean = false,
) {
    fun title(isRussian: Boolean): String = if (isRussian) titleRu else titleEn
    fun fact(isRussian: Boolean): String = if (isRussian) factRu else factEn
    fun matches(date: LocalDate): Boolean =
        if (isDay256) date.dayOfYear == 256 else (date.monthValue == month && date.dayOfMonth == day)
}

data class UpcomingTechEvent(
    val event: TechHistoryEvent,
    val daysUntil: Int,
    val dateLabel: String,
)

data class CalendarContext(
    val date: LocalDate,
    val source: DateTimeSource,
    val themeId: SeasonalThemeId,
    val isPeakDay: Boolean,
    val holidayFact: String,
    val todayEvents: List<TechHistoryEvent>,
    val nextEvent: UpcomingTechEvent?,
    val displayDate: String,
) {
    val activeSeasonalAccentHex: String?
        get() = themeId.accentHex
}

fun interface NetworkDateProvider {
    /** Returns UTC/local date obtained from network HTTP `Date` header, or null on error/offline. */
    fun fetchNetworkDate(): LocalDate?
}

object HttpDateHeaderProvider : NetworkDateProvider {
    private const val ENDPOINT = "https://api.github.com"

    override fun fetchNetworkDate(): LocalDate? {
        val conn = runCatching { URL(ENDPOINT).openConnection() as? HttpURLConnection }.getOrNull() ?: return null
        return try {
            conn.requestMethod = "HEAD"
            conn.connectTimeout = 4_000
            conn.readTimeout = 4_000
            conn.instanceFollowRedirects = false
            conn.setRequestProperty("User-Agent", "BootFI-ClockCheck")
            val dateHeader = conn.getHeaderField("Date") ?: return null
            ZonedDateTime.parse(dateHeader, DateTimeFormatter.RFC_1123_DATE_TIME)
                .withZoneSameInstant(ZoneOffset.UTC)
                .toLocalDate()
        } catch (_: Throwable) {
            null
        } finally {
            conn.disconnect()
        }
    }
}

object SeasonalCalendarResolver {
    private val MONTHS_RU = arrayOf("янв", "фев", "мар", "апр", "мая", "июн", "июл", "авг", "сен", "окт", "ноя", "дек")
    private val MONTHS_EN = arrayOf("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

    val EVENTS: List<TechHistoryEvent> = listOf(
        TechHistoryEvent(1, 1, 1983, TechHistoryCategory.INTERNET, "Флаг-день TCP/IP (рождение Интернета)", "TCP/IP Flag Day (birth of the Internet)", "ARPANET полностью переключился с NCP на стек TCP/IP — разные сети смогли объединиться в единый Internet.", "ARPANET switched from NCP to TCP/IP, allowing independent networks to interconnect as the Internet."),
        TechHistoryEvent(1, 15, 2001, TechHistoryCategory.OPEN_SOURCE, "Запуск Википедии", "Wikipedia launched", "Открытая энциклопедия заработала на свободном движке и лицензии, став крупнейшей базой знаний в сети.", "The open encyclopedia launched on free software and open licensing, becoming the largest knowledge base online."),
        TechHistoryEvent(3, 8, 1942, TechHistoryCategory.COMPUTERS, "Женщины-пионеры IT и связи", "Women pioneers in computing & radio", "Ада Лавлейс (первый алгоритм), Грейс Хоппер (компилятор) и Хеди Ламарр (frequency-hopping для радиосвязи).", "Ada Lovelace (first algorithm), Grace Hopper (compiler), and Hedy Lamarr (frequency-hopping spread spectrum)."),
        TechHistoryEvent(3, 12, 1989, TechHistoryCategory.INTERNET, "Предложение World Wide Web (CERN)", "World Wide Web proposal (CERN)", "Тим Бернерс-Ли представил документ «Information Management: A Proposal» — чертёж гипертекстовой паутины.", "Tim Berners-Lee submitted 'Information Management: A Proposal', the blueprint for the World Wide Web."),
        TechHistoryEvent(4, 1, 1990, TechHistoryCategory.INTERNET, "RFC 1149: IP поверх почтовых голубей", "RFC 1149: IP over Avian Carriers", "Самый знаменитый апрельский RFC IETF, доказавший, что сетевые инженеры умеют шутить строго по стандарту.", "The most famous April Fools RFC, showing networking engineers love standards-compliant humor."),
        TechHistoryEvent(4, 7, 1969, TechHistoryCategory.INTERNET, "Публикация RFC 1 (Стив Крокер)", "RFC 1 published (Steve Crocker)", "Первый документ Request for Comments положил начало открытой культуре стандартизации Интернета.", "The first Request for Comments launched the open culture of Internet standardization."),
        TechHistoryEvent(4, 30, 1993, TechHistoryCategory.OPEN_SOURCE, "CERN открыл WWW в общественное достояние", "CERN placed WWW in the public domain", "Решение сделать протоколы HTTP и HTML бесплатными без патентов обеспечило взрывной рост сети.", "Making HTTP and HTML royalty-free fueled the explosive global growth of the web."),
        TechHistoryEvent(5, 15, 2015, TechHistoryCategory.OPEN_SOURCE, "Релиз Rust 1.0", "Rust 1.0 released", "Вышла стабильная версия языка Rust — сегодня именно на нём написано безопасное сетевое ядро BootFI.", "Rust 1.0 shipped — today it powers BootFI's memory-safe networking core."),
        TechHistoryEvent(8, 6, 1991, TechHistoryCategory.INTERNET, "Первый веб-сайт в мире (info.cern.ch)", "First website goes live (info.cern.ch)", "Страница объясняла, как работает World Wide Web и как поднять свой собственный веб-сервер.", "The page explained the World Wide Web and how to host your own server."),
        TechHistoryEvent(8, 25, 1991, TechHistoryCategory.OPEN_SOURCE, "Анонс ядра Linux", "Linux kernel announced", "Линус Торвальдс написал в Usenet: «Я делаю бесплатную ОС — просто хобби, не будет такой большой, как GNU».", "Linus Torvalds posted to Usenet: 'I'm doing a (free) operating system — just a hobby, won't be big and professional like gnu.'"),
        TechHistoryEvent(9, 2, 1969, TechHistoryCategory.COMPUTERS, "Первое соединение хоста с IMP (UCLA)", "First host-to-IMP connection (UCLA)", "Компьютер Sigma 7 обменялся первыми пакетами со шлюзом IMP — физический старт пакетной коммутации.", "UCLA's Sigma 7 exchanged the first packets with an IMP gateway, kicking off packet switching."),
        TechHistoryEvent(9, 13, 2002, TechHistoryCategory.COMPUTERS, "День программиста (256-й день / 0x100)", "Programmer's Day (Day 256 / 0x100)", "256-й день года (12 сентября в високосный) посвящён всем, кто пишет код и поддерживает сети.", "The 256th day of the year (Sep 12 in leap years) celebrates programmers and network engineers.", isDay256 = true),
        TechHistoryEvent(9, 27, 1983, TechHistoryCategory.OPEN_SOURCE, "Анонс проекта GNU", "GNU project announced", "Ричард Столлман объявил о создании полностью свободной UNIX-совместимой операционной системы.", "Richard Stallman announced plans for a completely free UNIX-like operating system."),
        TechHistoryEvent(10, 29, 1969, TechHistoryCategory.INTERNET, "Первое сообщение по ARPANET: «LO»", "First ARPANET message: 'LO'", "Узел UCLA отправил «LOGIN» в Стэнфорд; система зависла после двух букв «L» и «O» — исторический старт сети.", "UCLA tried sending 'LOGIN' to Stanford; the system crashed after 'LO', marking the start of networked messaging."),
        TechHistoryEvent(10, 31, 2008, TechHistoryCategory.INTERNET, "Whitepaper P2P-сети Bitcoin", "Bitcoin P2P whitepaper published", "Опубликовано описание децентрализованного протокола консенсуса без единого центра доверия.", "A decentralized consensus protocol without a single trusted intermediary was proposed."),
        TechHistoryEvent(12, 9, 1968, TechHistoryCategory.COMPUTERS, "«Мать всех демонстраций» Энгельбарта", "Engelbart's 'Mother of All Demos'", "Впервые показаны компьютерная мышь, гипертекст, видеосвязь и совместное редактирование документов.", "Introduced the computer mouse, hypertext, video conferencing, and real-time collaborative editing."),
        TechHistoryEvent(12, 20, 1990, TechHistoryCategory.INTERNET, "Запуск первого HTTP-сервера на NeXTcube", "First HTTP server on NeXTcube", "Тим Бернерс-Ли поднял первый веб-сервер и браузер WorldWideWeb в лаборатории CERN.", "Tim Berners-Lee launched the first web server and WorldWideWeb browser at CERN."),
        TechHistoryEvent(12, 25, 1990, TechHistoryCategory.INTERNET, "Первый HTTP-сеанс через Интернет", "First HTTP session over the Internet", "25 декабря 1990 года клиент и сервер в CERN впервые успешно обменялись HTTP-пакетами по сети.", "A client and server at CERN completed the first successful HTTP communication over the Internet."),
    )

    fun formatDateShort(date: LocalDate, isRussian: Boolean): String {
        val m = (if (isRussian) MONTHS_RU else MONTHS_EN)[date.monthValue - 1]
        return if (isRussian) "${date.dayOfMonth} $m ${date.year}" else "$m ${date.dayOfMonth}, ${date.year}"
    }

    fun resolve(
        date: LocalDate = LocalDate.now(),
        source: DateTimeSource = DateTimeSource.DEVICE_CLOCK,
        isRussian: Boolean = true,
    ): CalendarContext {
        val m = date.monthValue
        val d = date.dayOfMonth
        val doy = date.dayOfYear

        val (themeId, isPeakDay) = when {
            (m == 12 && d >= 25) || (m == 1 && d <= 7) ->
                SeasonalThemeId.NEW_YEAR to ((m == 12 && d == 31) || (m == 1 && d == 1))
            (m == 10 && d >= 25) || (m == 11 && d <= 2) ->
                SeasonalThemeId.HALLOWEEN to (m == 10 && d == 31)
            m == 3 && d in 6..10 ->
                SeasonalThemeId.SPRING to (m == 3 && d == 8)
            m == 4 && d == 1 ->
                SeasonalThemeId.APRIL_FOOLS to true
            doy == 256 ->
                SeasonalThemeId.CODER_DAY to true
            else -> SeasonalThemeId.NONE to false
        }

        val todayEvents = EVENTS.filter { it.matches(date) }
        val nextEvent = findNextEvent(date, isRussian)

        return CalendarContext(
            date = date,
            source = source,
            themeId = themeId,
            isPeakDay = isPeakDay,
            holidayFact = if (isPeakDay) themeId.peakFact(isRussian) else "",
            todayEvents = todayEvents,
            nextEvent = nextEvent,
            displayDate = formatDateShort(date, isRussian),
        )
    }

    private fun findNextEvent(date: LocalDate, isRussian: Boolean): UpcomingTechEvent? {
        var best: UpcomingTechEvent? = null
        var bestDays = Int.MAX_VALUE
        for (ev in EVENTS) {
            var candidate = if (ev.isDay256) {
                LocalDate.ofYearDay(date.year, 256)
            } else {
                LocalDate.of(date.year, ev.month, ev.day)
            }
            if (!candidate.isAfter(date)) {
                candidate = if (ev.isDay256) {
                    LocalDate.ofYearDay(date.year + 1, 256)
                } else {
                    LocalDate.of(date.year + 1, ev.month, ev.day)
                }
            }
            val diff = ChronoUnit.DAYS.between(date, candidate).toInt()
            if (diff in 1 until bestDays) {
                bestDays = diff
                val m = (if (isRussian) MONTHS_RU else MONTHS_EN)[candidate.monthValue - 1]
                val label = if (isRussian) "${candidate.dayOfMonth} $m" else "$m ${candidate.dayOfMonth}"
                best = UpcomingTechEvent(event = ev, daysUntil = diff, dateLabel = label)
            }
        }
        return best
    }
}
