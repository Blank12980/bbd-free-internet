# BootFI · Дизайн-система и архитектура UI («Quiet Pure»)

## Визуальные токены

BootFI использует минималистичную систему **Quiet Pure** поверх Material 3 (`android/app/src/main/java/org/bootfi/android/ui/theme/`): плоские поверхности с тонкими разделителями (`1.dp` в обычных темах, `1.5.dp` в контрастных), режим **«Как на устройстве»** (`BootfiThemeMode.SYSTEM`, выбран по умолчанию и следует системной светлой/тёмной теме), **4 явных темы оформления** (`light`, `light-hc`, `dark`, `dark-hc`) и настраиваемый акцентный цвет с автоматической подгонкой контрастности (`BootfiContrastSolver`: `>= 4.5:1` AA и `>= 7.0:1` AAA).

| Роль / Тема | Светлая (`light`) | Светлая контрастная (`light-hc`) | Тёмная (`dark`) | Тёмная контрастная (`dark-hc`) |
| --- | --- | --- | --- | --- |
| `bg` / `surface` | `#FFFFFF` / `#F6F7F9` | `#FFFFFF` / `#FFFFFF` | `#0E1013` / `#15181D` | `#000000` / `#000000` |
| `fg` / `fgMuted` | `#111317` / `#5B626E` | `#000000` / `#18181B` | `#ECEEF2` / `#929BA8` | `#FFFFFF` / `#E4E4E7` |
| `border` / толщина | `#E5E7EB` / `1.dp` | `#000000` / `1.5.dp` | `#232831` / `1.dp` | `#E4E4E7` / `1.5.dp` |
| `okFg` / `okBg` | `#15803D` / `#F0FDF4` | `#005A2B` / `#FFFFFF` | `#4ADE80` / `#102418` | `#5CFF9D` / `#000000` |
| `warnFg` / `warnBg` | `#B45309` / `#FFFBEB` | `#6B3600` / `#FFFFFF` | `#FBBF24` / `#261C0B` | `#FFD447` / `#000000` |
| `errFg` / `errBg` | `#B91C1C` / `#FEF2F2` | `#990000` / `#FFFFFF` | `#F87171` / `#2B1214` | `#FF8585` / `#000000` |

### Настраиваемый акцентный цвет (`Color.kt`, `AppearanceSheet.kt`)

- Пресеты: Моно (`#71717A`), Синий (`#2563EB`), Изумруд (`#10B981`), Янтарь (`#D97706`), **Индиго (`#6366F1`, выбран по умолчанию)**, Кармин (`#DC2626`), Бирюза (`#0D9488`), а также произвольный ползунок оттенка и поле Hex с валидацией ошибок ввода и живым превью контрастных токенов (AA/AAA) до явного применения или сброса.
- `BootfiContrastSolver` вычисляет `accent`, `onAccent`, `accentFg`, `accentSoft`, `accentBorder`, гарантируя минимальный контраст `4.5:1` в `light`/`dark` и `7.0:1` в `light-hc`/`dark-hc`.

## Типографика и сетка

- Определены в `Type.kt` (`headlineMedium` 25sp SemiBold, `headlineSmall` 22sp SemiBold, `titleMedium` 16sp SemiBold, `bodyMedium` 14sp Regular, `labelMedium` 12sp Medium, `labelSmall` 11sp uppercase + `BootfiMonoStyle` с `tnum`).
- Адаптивная навигация: на узких экранах `< 600.dp` — 4 вкладки `NavigationBar` (**Главная**, **Профили**, **Узлы**, **Защита**) + кнопки TopBar (`Оформление`, `Система`); на планшетах `>= 600.dp` — `NavigationRail` с закреплённой внизу вкладкой `Система`. Экран ручных правил приложений (`AppsScreen`) открывается по кнопке из **Профили** или **Защита**.

## Основные компоненты и состояния (`CommonComponents.kt`, `QuietFeedback.kt`)

- **`BootfiLogo`:** векторная эмблема [`ic_bootfi_logo.xml`](android/app/src/main/res/drawable/ic_bootfi_logo.xml) (`fillType="evenOdd"`) без внешнего кольца/кружка (`MainActivity`, `OnboardingScreen`, `HomeScreen`, `DeveloperSection`, `SystemScreen`).
- **`QuietRow` / `QuietSwitchRow` / `QuietSectionHeader`:** плоские строки (`minHeight = 54.dp`) с разделителями `HorizontalDivider`.
- **`QuietAlertStrip` (`WarningBanner`):** левая цветная полоса (`3.dp` / `4.dp`) для ошибок валидации, офлайн (`BaseNetworkLost`), Captive Portal (с `QuietProgressBar` 5 мин), Private DNS и предупреждений Lockdown.
- **`BootfiToastHost`:** стек до `3` плоских уведомлений с 4 семантическими тонами (`NEUTRAL`, `OK`, `WARN`, `ERR`), `Undo`-действиями (удаление узла/профиля, блокировка приложения, остановка VPN) и кнопкой закрытия `>=44.dp`.
- **`TopProgressHairline`, `QuietSpinner`, `QuietProgressBar` и скелетоны:** `2.dp` верхняя полоса фоновых операций, индикатор последовательной проверки узлов и прогресс загрузки APK + проверки SHA-256, а также `HomeSkeleton`, `AppsSkeleton`, `NodesSkeleton` и `DiagnosticsSkeleton`.
- **`LockdownStopDialog`:** подтверждение остановки под Android Lockdown с кнопкой удержания `1.5 с` (`1500 ms` заполнение / `200 ms` откат) и кнопкой «Остановить всё равно».

## Карта экранов

1. **Онбординг (`OnboardingScreen`):** 3 плоских шага локального черновика: выбор стартовых доменных пакетов (**Base Pack**, **Соцсети**, **ИИ-сервисы**, все 3 включены по умолчанию) + согласие на Smart DNS → обзор архитектуры по умолчанию (`Apps > Domains`, 0 логов) и согласия хранения сетей/обновлений → опциональная живая калибровка в реальном времени (**Домашний Wi-Fi** → **Мобильная сеть**, любой шаг можно пропустить).
2. **Главная (`HomeScreen`):** hero-эмблема `84.dp`, единый статус, карточка активных доменных пакетов и приоритета конфликтов (переход в **Профили**), кнопка запуска/остановки (`48.dp` pill), баннер временного авто-переопределения, интерактивный блок **«Автоподбор стратегий»** (стриминговый прогресс `0–100%`, этап включая Smart DNS / Proxy / Relay, кликабельные чипы сервисов с первопричиной блокировки и победителем маршрутизации) и карточка **«Как идёт трафик»**.
3. **Профили (`ProfilesScreen`):** слоёный стек доменных профилей с приоритетом сверху вниз (`▲`/`▼`), создание/удаление пользовательских профилей, редактор доменных правил (`Domains`, `CIDR`, `Node`/`Block`, `QUIC:443`), переключатель `RulePrecedenceMode` (`App rules first` по умолчанию / `Profiles first`), каталог **Smart DNS** (`18` встроенных + свои DoH/DoT), сухой прогон домена (`Domain route dry-run`), живая калибровка и переход к ручным правилам приложений.
4. **Приложения (`AppsScreen`, ручной подэкран из Профили / Защита):** баннер «только вручную» (исключён из `AutoTune`) + активный приоритет конфликтов, область перехвата, фильтры правил, настройка per-app **DNS override** (`Inherit` / `System DNS` / `Quad9` / `AdGuard` / `Custom DoH`), кнопка «Что произойдёт?» (`nativePreviewRoute`) и `ModalBottomSheet` редактирования правила приложения.
5. **Узлы (`ConnectionsScreen`):** список по приоритету с переключателями, последовательная проверка всех узлов с полосой прогресса, бейджи доступности сервисов, индикаторы отсутствующих секретов Keystore, редактор узлов (включая **`WSS Relay`** с URL `wss://...`, опциональным Bearer-токеном в Keystore, SNI override и внешним DPI desync) и импорт `.conf`/URI/`wss://` + SAF.
6. **Защита (`ProtectionScreen`):** режимы Kill Switch, статусы Always-on/Lockdown, настройка DNS (`Tunnel`, `DoH`, `DoT`, `Plain UDP`) с отдельной политикой резерва (`Strict`, `Balanced`, `Max availability`), IPv6, LAN, автозапуск, переход к **ручным правилам приложений** и в **Центр приватности и согласия**.
7. **Экран восстановления (`RecoveryScreen`) и Центр приватности (`PrivacyCenterScreen`):** при `NeedsRecovery` открывается сценарий без автозапуска VPN с сохранением исходных данных; Центр приватности включает независимый переключатель каталога **Smart DNS**.
8. **Система и Разработка (`SystemScreen` + `DeveloperSection`):** иерархический Settings Hub вместо тесных табов (`Главная настроек`, `Приватность и данные`, `Сеть и DPI`, `Диагностика и журнал`, `Профили и импорт`, `Обновления и о приложении`) + раздел `Разработка`.
9. **Единая проекция поверхностей (`BootfiSurfaceProjection`):** `HomeScreen`, приватное уведомление Android (`VISIBILITY_PRIVATE`), обезличенная публичная версия на экране блокировки (`setPublicVersion`) и Quick Settings Tile синхронно отражают состояние и фазы применения ревизий.

## Доступность и локализация

- Поддержка масштабного шрифта, минимальных областей нажатия `>= 44–48.dp`, выбор языка приложения (`Как на устройстве` / `Русский` / `English`, [`BootfiLocaleHelper`](android/app/src/main/java/org/bootfi/android/data/BootfiLocaleHelper.kt)), переведённый слой ошибок [`BootfiErrorTranslator`](android/app/src/main/java/org/bootfi/android/data/BootfiErrorTranslator.kt) и полная локализация: английский по умолчанию ([`values/strings.xml`](android/app/src/main/res/values/strings.xml)) и русский ([`values-ru/strings.xml`](android/app/src/main/res/values-ru/strings.xml)).
