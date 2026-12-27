package org.bootfi.android.data

/**
 * Translates native Rust, parser, updater, and transport diagnostic error messages into
 * natural Russian (or clean English), keeping diagnostic parameters (codes, ports, host names).
 */
object BootfiErrorTranslator {
    fun translateValidation(code: String, rawMessage: String, isRussian: Boolean): String {
        if (!isRussian) return rawMessage.ifBlank { code }
        return when (code.lowercase()) {
            "unsupported_schema_version" -> "Неподдерживаемая версия схемы профиля (требуется обновление BootFI)"
            "empty_identifier" -> "Идентификатор профиля или узла не может быть пустым"
            "duplicate_node_id" -> "Обнаружен дублирующийся идентификатор узла"
            "missing_node_reference" -> "Указанный в правиле узел не существует в профиле"
            "no_tunnel_for_strict_rule" -> "Для строгого правила или Kill Switch требуется минимум один внешний туннель или прокси"
            "empty_allow_list" -> "Белый список приложений должен содержать хотя бы одно приложение"
            "own_package_in_allow_list" -> "Собственный пакет BootFI нельзя включать в VPN AllowList"
            "invalid_mtu" -> "Некорректный размер MTU или TCP MSS (MTU: 1280–9000, MSS: 88–1460)"
            "invalid_address" -> "Указан некорректный адрес хоста, порт, CIDR или IP"
            "invalid_key_format" -> "Публичный ключ WireGuard должен быть длиной 32 байта в Base64"
            "invalid_obfuscation" -> "Некорректные параметры обфускации AmneziaWG (Jc/Jmin/Jmax/S1/S2/H1–H4)"
            "insecure_plaintext_auth" -> "Передача пароля без шифрования на SOCKS5/HTTP требует явного подтверждения"
            "empty_dns_servers" -> "Укажите хотя бы один IP-адрес DNS-резолвера"
            "native_unavailable" -> "Нативный модуль проверки конфигурации недоступен"
            else -> translateError(rawMessage, isRussian = true)
        }
    }

    fun translateError(raw: String?, isRussian: Boolean): String {
        val text = raw?.trim().orEmpty()
        if (text.isEmpty()) {
            return if (isRussian) "Неизвестная ошибка" else "Unknown error"
        }
        if (!isRussian) {
            return when {
                text == "carrier_foreign_ip_restricted" ->
                    "Carrier blocks foreign IPs (domestic network reachable; allowlist mode detected)"
                text == "all_services_blocked" -> "All target services are unreachable"
                text.startsWith("partial:") -> {
                    val ratio = text.removePrefix("partial:").trim()
                    "Partial access ($ratio services)"
                }
                text == "no_selected_targets" ->
                    "No eligible targets for check (rate-limited or none configured)"
                text == "policy_apply_failed" ->
                    "Could not apply settings; previous configuration kept"
                text == "plugin_blocked" ->
                    "Blocked by active Rust/WASM plugin policy hook"
                text == "plugin_route_preferred" ->
                    "Route preferred by active Rust/WASM plugin"
                text == "diagnostics_busy" ->
                    "Another diagnostic check is already running"
                text.startsWith("HTTP proxy auth error") || text.contains("407") ->
                    "Proxy sign-in requested (HTTP 407)"
                text == "HTTP 429" || text.startsWith("HTTP 429 ") ->
                    "Service rate-limited requests (HTTP 429)"
                text == "HTTP 401" || text.startsWith("HTTP 401 ") ->
                    "Authentication requested (HTTP 401)"
                text == "HTTP 403" || text.startsWith("HTTP 403 ") ->
                    "Access denied (HTTP 403)"
                text.startsWith("HTTP 5") && !text.contains("GitHub", ignoreCase = true) && !text.contains("downloading", ignoreCase = true) ->
                    "Service returned an error ($text)"
                else -> text
            }
        }

        // Exact & structured error codes from Rust JNI / Updater / Parsers / VpnService
        return when {
            text == "carrier_foreign_ip_restricted" ->
                "Мобильный оператор блокирует зарубежные IP (внутренняя сеть доступна — режим «белых списков»)"
            text == "cancelled" -> "Поиск остановлен пользователем"
            text == "all_services_blocked" -> "Все целевые сервисы заблокированы сетью"
            text.startsWith("partial:") -> {
                val ratio = text.removePrefix("partial:").trim()
                "Частичная доступность ($ratio сервисов)"
            }
            text == "Native startup failed" -> "Сбой запуска нативного VPN-ядра"
            text == "Invalid probe response" -> "Некорректный ответ модуля проверки узла"
            text == "Profile validation failed" -> "Профиль не прошёл проверку"
            text == "plugin_blocked" -> "Заблокировано активным Rust/WASM-плагином"
            text == "plugin_route_preferred" -> "Маршрут выбран активным Rust/WASM-плагином"
            text == "Invalid profile" -> "Некорректная конфигурация профиля"
            text == "Invalid rule" -> "Некорректное правило маршрутизации"
            text == "Probe failed" -> "Сбой проверки узла"
            text == "Empty import text" -> "Вставленный текст конфигурации пуст"
            text == "Missing [Interface] PrivateKey" -> "В секции [Interface] отсутствует PrivateKey"
            text == "Missing [Peer] PublicKey" -> "В секции [Peer] отсутствует PublicKey"
            text == "Missing [Peer] Endpoint" -> "В секции [Peer] отсутствует Endpoint"
            text == "Missing URI scheme" -> "Отсутствует схема URI (ожидается socks5://, http:// или https://)"
            text == "Missing host in URI" -> "В URI не указан адрес хоста"
            text == "Endpoint must be host:port" -> "Endpoint должен быть в формате host:port"
            text == "Invalid IPv6 endpoint port" -> "Некорректный порт в IPv6 Endpoint"
            text == "Invalid endpoint port" -> "Некорректный порт Endpoint"
            text.startsWith("Unsupported URI scheme:") -> {
                val scheme = text.substringAfter(":").trim()
                "Неподдерживаемая схема URI: $scheme"
            }
            text.startsWith("Invalid integer for ") -> {
                val tail = text.removePrefix("Invalid integer for ")
                "Некорректное целое число для $tail"
            }
            text.startsWith("Invalid header integer for ") -> {
                val tail = text.removePrefix("Invalid header integer for ")
                "Некорректный заголовок для $tail"
            }
            text.startsWith("Invalid AmneziaWG config:") -> {
                val tail = text.substringAfter(":").trim()
                "Некорректные параметры AmneziaWG: $tail"
            }
            text.startsWith("Import parse failed:") -> {
                val tail = text.substringAfter(":").trim()
                "Ошибка разбора профиля JSON: $tail"
            }
            text == "Failed to check GitHub Releases" -> "Не удалось проверить обновления на GitHub"
            text == "Download failed" -> "Сбой загрузки файла обновления"
            text.startsWith("HTTP ") -> {
                val isGitHub = text.contains("GitHub", ignoreCase = true) ||
                    text.contains("downloading", ignoreCase = true)
                when {
                    isGitHub && (text.contains("403") || text.contains("429")) ->
                        "Ограничение запросов GitHub (лимит API), попробуйте позже"
                    isGitHub && text.contains("404") ->
                        "Релиз или файл обновления не найден (HTTP 404)"
                    isGitHub ->
                        "Ошибка сервера GitHub (${text.substringBefore("from").substringBefore("downloading").trim()})"
                    text.contains("429") ->
                        "Сервис ограничил частоту запросов (HTTP 429)"
                    text.contains("407") || text.contains("proxy auth", ignoreCase = true) ->
                        "Прокси запрашивает вход (HTTP 407)"
                    text.contains("401") ->
                        "Требуется авторизация (HTTP 401)"
                    text.contains("403") ->
                        "Доступ отклонён (HTTP 403)"
                    text.startsWith("HTTP 5") ->
                        "Сервис вернул ошибку ($text)"
                    else ->
                        "Ответ сервиса: $text"
                }
            }
            text.startsWith("Unexpected HTTP status") -> {
                val code = text.removePrefix("Unexpected HTTP status").trim()
                "Неожиданный код ответа HTTP ($code)"
            }
            text == "Truncated or missing HTTP response headers" ->
                "Ответ оборвался до завершения заголовков HTTP"
            text.startsWith("Incomplete HTTP body") -> {
                val tail = text.removePrefix("Incomplete HTTP body").trim()
                "Неполное тело ответа HTTP $tail".trim()
            }
            text == "Redirect to a possible block page" ->
                "Перенаправление на возможную страницу блокировки"
            text == "no_selected_targets" ->
                "Нет доступных целей для проверки (лимит сервера или пустое правило)"
            text == "policy_apply_failed" ->
                "Не удалось применить настройки; сохранён предыдущий вариант"
            text == "diagnostics_busy" ->
                "Уже выполняется другая проверка"
            text.startsWith("No APK asset published") -> "В выбранном релизе отсутствует APK-файл"
            text.startsWith("Missing SHA256SUMS.txt") -> "В релизе отсутствует файл контрольных сумм SHA256SUMS.txt"
            text.startsWith("No SHA-256 entry for") -> "В SHA256SUMS.txt не найдена контрольная сумма APK"
            text.startsWith("SHA-256 verification failed") -> "Ошибка проверки контрольной суммы SHA-256 файла"
            text == "DNS lookup failed" || text == "DNS lookup failed or timed out" ->
                "Сбой или таймаут DNS-запроса"
            text == "DNS returned private/hijacked IP" -> "Провайдер подменил DNS на локальный IP"
            text.startsWith("Bypassed with ") -> {
                val strat = text.removePrefix("Bypassed with ").trim()
                "Обход выполнен: $strat"
            }
            text.startsWith("Smart DNS") -> "Smart DNS: $text"
            text.startsWith("Geo-blocked") || text.contains("location is not supported", ignoreCase = true) ->
                "Геоблокировка на стороне сервиса (нужен прокси или WSS Relay)"
            text.contains("WAF", ignoreCase = true) || text.contains("challenge", ignoreCase = true) ->
                "Проверка WAF / антибот на стороне сервиса"
            text.startsWith("HTTP 200") || text == "Direct TLS OK" -> "Прямое TLS/HTTP-соединение работает"
            text == "WS 101 Switching Protocols OK" -> "WebSocket-мост Telegram работает (HTTP 101)"
            text.startsWith("CF Proxy ") -> {
                val tail = text.removePrefix("CF Proxy ").trim()
                "Cloudflare Proxy работает: $tail"
            }
            text.startsWith("WS 101 OK") -> {
                val gw = text.substringAfter("OK").trim()
                "WebSocket Telegram работает $gw".trim()
            }
            text == "TCP SYN-ACK OK" || text == "TCP 443 OK" -> "Порт TCP 443 доступен"
            text.startsWith("Body stalled at") -> {
                val kb = text.removePrefix("Body stalled at").substringBefore("KB").trim()
                "Обрыв передачи на $kb КБ (DPI-троттлинг 16 КБ)"
            }
            text.startsWith("TCP port") && text.contains("unreachable") -> {
                "Порт TCP заблокирован или таймаут подключения"
            }
            text.startsWith("TCP 443 unreachable") -> {
                val gw = text.substringAfter("unreachable").trim()
                "Шлюз TCP 443 недоступен $gw".trim()
            }
            text.startsWith("TLS handshake failed") -> "Сбой TLS-рукопожатия (DPI-блокировка SNI)"
            text.startsWith("TLS certificate mismatch") -> "Обнаружена подмена TLS-сертификата (MITM)"
            text.startsWith("WS upgrade failed") -> "Шлюз Telegram отклонил WebSocket-рукопожатие"
            text.contains("Carrier IP-blocked all Telegram DC subnets") ->
                "Оператор заблокировал IP-подсети Telegram (443/5222/80) — укажите Telegram WS Relay (CF Worker) в «Система → Сеть» или добавьте внешний узел"
            text.startsWith("TCP 443 blocked; Telegram MTProto port ") -> {
                val tail = text.removePrefix("TCP 443 blocked; Telegram MTProto port ")
                "Порт 443 заблокирован, доступен MTProto-порт $tail"
            }
            text.contains("All Telegram WS gateway endpoints unreachable") ->
                "Все WebSocket-шлюзы Telegram недоступны по TCP 443"
            text.contains("WireGuard handshake timed out") -> "Таймаут рукопожатия WireGuard"
            text.contains("VpnService.protect returned false") -> "Не удалось защитить сокет от петли VPN"
            text.contains("timed out", ignoreCase = true) || text.contains("timeout", ignoreCase = true) ->
                "Превышено время ожидания ответа от узла"
            text.contains("connection refused", ignoreCase = true) -> "Соединение отклонено узлом"
            text.contains("reset by peer", ignoreCase = true) -> "Соединение сброшено (TCP RST / DPI)"
            text.contains("UnknownHostException", ignoreCase = true) ||
                text.contains("Unable to resolve host", ignoreCase = true) ->
                "Нет подключения или не удаётся разрешить адрес сервера"
            text.contains("Malformed") || text.contains("Invalid") -> "Некорректный формат данных: $text"
            else -> text
        }
    }
}
