# BootFI · Дизайн-система и архитектура UI

## Визуальные токены

BootFI использует Material 3 с динамическими светлыми/тёмными поверхностями и семантическими цветами состояний маршрутизации из `android/app/src/main/java/org/bootfi/android/ui/theme/Color.kt`.

| Токен | Hex | Семантика |
| --- | --- | --- |
| `BootfiPrimaryLight` / `Dark` | `#0F5E9C` / `#8CC5FF` | Основные действия, активная навигация, нейтральная информация |
| `StateProtected` / Container | `#127A4E` / `#D8F5E6` | Туннель и политика активны, узел исправен |
| `StateDirect` / Container | `#2B6CB0` / `#DCEBFF` | Разрешённый прямой выход или шаг мастера |
| `StateDegraded` / Container | `#B7791F` / `#FFF0D1` | Частичная блокировка, Captive Portal, конфликт Private DNS, активный чужой VPN |
| `StateBlocked` / Container | `#C53030` / `#FEE2E2` | Строгий отказ, ошибка конфигурации, опасная остановка |

## Типографика и сетка

- Определены в `Type.kt` (`headlineSmall` 22sp SemiBold, `titleMedium` 16sp SemiBold, `bodyMedium` 14sp Regular, `labelMedium` 12sp Medium).
- Отступы экрана `16.dp`, расстояние между карточками `12.dp`, радиусы `16.dp` (`SectionCard`), `14.dp` (`WarningBanner`), `8.dp` (`StatusBadge`).

## Основные компоненты и состояния

- **`StatusBadge`:** отображает статусы `PROTECTED`, `DIRECT`, `WARNING`/`DEGRADED`, `BLOCKED` и `NEUTRAL`.
- **`SectionCard`:** стандартная карточка с заголовком, опциональным бейджем/переключателем и структурированным содержимым.
- **`WarningBanner`:** глобальный/контекстный баннер для ошибок валидации, активного стороннего VPN, Captive Portal (с обратным отсчётом 5 мин), конфликта Private DNS и предупреждений Lockdown.
- **`LockdownStopDialog`:** подтверждение при попытке остановить BootFI во время активного системного режима Android «Блокировка без VPN» (вызывается и с главного экрана, и из уведомления/плитки).

## Карта экранов

1. **Онбординг (`OnboardingScreen`):** 5 шагов прозрачной настройки (назначение VPN → область перехвата `AllApps`/`DenyList`/`AllowList` → локальная совместимость или внешний узел → Kill Switch с кнопкой добавления узла при `Strict` → запрос разрешения Android).
2. **Главная (`HomeScreen`):** статус сервиса, счётчики потоков, область перехвата, статус Always-on/Lockdown, причина деградации, список узлов с `NodeHealthBadge`/RTT и баннеры Captive Portal (обратный отсчёт) / Private DNS.
3. **Приложения (`AppsScreen`):** область перехвата (`AllApps`/`DenyList`/`AllowList` с чекбоксами), показ системных приложений, поиск, фильтры правил, выбор правила (`Auto`, `Direct`, `Tunnel`, `MandatoryNode`, `Block`) и профиля качества (`Default`, `Voice`, `Video`, `Files`, `Saver`).
4. **Узлы (`ConnectionsScreen`):** добавление, редактирование, сортировка приоритета (`▲`/`▼`), переключение и probing узлов (WireGuard с PSK/`AllowedIPs`/keepalive/MTU, SOCKS5/HTTP/HTTPS с маскированными паролями, declared vs verified capabilities), а также импорт `.conf`/URI из текста или через SAF.
5. **Защита (`ProtectionScreen`):** Kill Switch, отдельные бейджи Always-on/Lockdown, DNS (`Tunnel DNS`, `DoH`, `DoT`, `Plain UDP`) с настройкой URL/хоста/порта/bootstrap, предупреждение LAN + Lockdown, IPv6 и автозапуск.
6. **Журнал (`DiagnosticsScreen`):** статистика байт, локализованная лента событий, кнопка «Проверить все узлы», копирование, Share (`ACTION_SEND`) и экспорт JSON-отчёта в файл через SAF.
7. **Прочее (`AdvancedScreen`):** блок обновлений из GitHub Releases (проверка, opt-in автопроверка, changelog, проверка SHA-256 и установка), управление несколькими именованными профилями, расширенные настройки локальной совместимости, экспорт/импорт профилей через SAF, откат к рабочему снимку и раздел «О приложении и лицензиях».

## Доступность и локализация

- Навигационные элементы снабжены `contentDescription` из строковых ресурсов.
- Полная локализация на русском ([`values/strings.xml`](android/app/src/main/res/values/strings.xml)) и английском ([`values-en/strings.xml`](android/app/src/main/res/values-en/strings.xml)).
