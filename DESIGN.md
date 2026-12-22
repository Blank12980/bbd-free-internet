# BootFI · Дизайн-система и архитектура UI (Material 3 Expressive + «Quiet Pure»)

## Визуальные токены

BootFI использует **Material 3 Expressive** с 5-уровневой Monet-иерархией поверхностей (`surfaceLowest` → `surfaceLow` → `surface` → `surfaceHigh` → `surfaceHighest`) в `android/app/src/main/java/org/bootfi/android/ui/theme/`, тонкие разделители (`1.dp` в обычных темах, `1.5.dp` в контрастных), режим **«Как на устройстве»** (`BootfiThemeMode.SYSTEM`), **4 явных темы** (`light`, `light-hc`, `dark`, `dark-hc`) и настраиваемый акцентный цвет с автоматической подгонкой контрастности (`BootfiContrastSolver`: `>= 4.5:1` AA и `>= 7.0:1` AAA против **всех 5 Monet-поверхностей**).

### Правила бренда и анимаций

- **Автономный логотип (`BootfiLogo`):** векторная эмблема [`ic_bootfi_logo.xml`](android/app/src/main/res/drawable/ic_bootfi_logo.xml) всегда отображается **без внешнего круга/кольца/подложки** (включая `HeroOrbCanvas` на Главной и TopBar с 5× пасхалкой).
- **25 Compose Canvas визуализаций** (`BootfiCanvasPrimitives.kt`, `BootfiCanvasesHome.kt`, `BootfiCanvasesScreens.kt`):
  - Глобальные слои: `AmbientMeshCanvas` и `HolidayFxCanvas` располагаются строго на `zIndex = 0` под UI-карточками (`zIndex = 1`) и полностью отключаются в High Contrast и `MotionDensity.REDUCED`.
  - Управление плотностью: `MotionDensity` (`MAX`, `BALANCED`, `ECO`, `REDUCED`) в разделе разработчика; при `reducedMotion || REDUCED` цикл `withFrameNanos` полностью останавливается.
  - Ключевые экраны: `HeroOrbCanvas`, `ServiceAvailabilityCanvas` (`%` + ECG), `ServiceBreakdownCanvas` (donut `%` + хосты), `TrafficRiverCanvas` (интерактивный 3-колоночный Sankey), `BandwidthScopeCanvas`, `AutoTuneRadarCanvas`, `DpiPacketCanvas`, `DpiStealthCanvas`, `TelemetryPipeCanvas`, `RoutePipelineCanvas`, `NodeTopologyCanvas`, `NodeRttSparkCanvas`, `ShieldBarrierCanvas`, `DnsShieldCanvas`, `OnboardingSceneCanvas`, `ThemePreviewCanvas`, `UpdateShaMatrixCanvas`, `LogWaterfallCanvas`, `WorkerFlowCanvas`, `ImportScannerCanvas`, `WarpScanCanvas`, `BootfiExpressiveLoader`.
- **Автоматические сезонные темы (без ручного выбора):** `SeasonalCalendarResolver` активирует палитру и эффекты строго по календарной дате (HTTP `Date` header с fallback на часы устройства): Новый год (`25 дек – 7 янв`, пик `31 дек`/`1 янв` с фактом дня), Хэллоуин (`25 окт – 2 ноя`), Весна (`6–10 мар`), 1 Апреля (`1 апр`), День программиста (`256-й день`, с учётом високосного года). Ручной селектор праздников отсутствует. В `NotificationsCalendarSheet` отображаются 18 исторических событий (Интернет, Компьютеры, Open Source).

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
- **`UpdateAvailableDialog` и индикатор в `TopAppBar`:** модальное окно релиза с переходом версий (`vX → vY`), размером APK, отметкой кэшированной SHA-256 верификации и отформатированным changelog показывается один раз при первом обнаружении новой версии; после закрытия или сворачивания возле названия `BootFI · …` в `TopAppBar` отображается компактная кликабельная иконка загрузки (спиннер во время скачивания или цветная точка готовности), открывающая окно повторно.
- **`LockdownStopDialog`:** подтверждение остановки под Android Lockdown с кнопкой удержания `1.5 с` (`1500 ms` заполнение / `200 ms` откат) и кнопкой «Остановить всё равно».

## Карта экранов

1. **Онбординг (`OnboardingScreen`):** 3 плоских шага локального черновика: включение **Base Pack** по умолчанию + пояснение о разблокировке **Соцсетей** и **ИИ-сервисов** после добавления узла → обзор архитектуры (`Apps > Domains`, 6h самопроверка) и согласий → интерактивный **Автоподбор стратегий** (**Домашний Wi-Fi** и **Мобильная сеть**, живые чипы сервисов и кнопка «Остановить»).
2. **Главная (`HomeScreen`):** баннер активной автоматической сезонной темы (с фактом дня в пик) или исторического события, `HeroOrbCanvas` (автономный логотип без круга + радиоволны/кометы), быстрые чипы (`Подбор`, `+ Worker / Прокси`, `Узлы`, `Приложения`), блок **«Автоподбор стратегий»** (`AutoTuneRadarCanvas`, `Центр` → `AutoTuneCenterSheet`, карточки сервисов с `%` доступности `ServiceAvailabilityCalculator` + `ServiceAvailabilityCanvas`, клик → `ServiceDetailSheet` с `ServiceBreakdownCanvas`, L1/L2/L3 замками, `DpiPacketCanvas` и переходом в `DPI_LAB`) и **«Как идёт трафик»** (`TrafficRiverCanvas` + 4 кликабельных канала + `BandwidthScopeCanvas`).
   - В `SystemScreen` добавлены: встроенная секция **`DPI_LAB`** в `NET` (`DpiPacketCanvas`, `DpiStealthCanvas`, `TelemetryPipeCanvas` и выбор источника телеметрии), `LogWaterfallCanvas` в `DIAGNOSTICS`, `UpdateShaMatrixCanvas` + раскрываемый список предыдущих релизов (`BootfiReleaseHistory`) + карточка автора и репозитория (`Blank12980`, `Blank12980/bbd-free-internet`, `Apache-2.0`) в `UPDATES`, строка **«Уведомления и календарь»** в `HUB`.
   - `ConnectionWizardSheet` (открывается с Главной и из Узлов) объединяет пошаговое добавление Cloudflare Worker (`WS/80`, Telegram, Telemetry), умный импорт URI/буфера обмена, ручной прокси и WARP/AmneziaWG с переходом к полному 17-протокольному редактору.
   - `AppearanceModalSheet` показывает `ThemePreviewCanvas`, 5 Monet-поверхностей и только-чтение статус автоматической сезонной темы со ссылкой на календарь.
   - Карточка автоподбора показывает одну причину и доступное действие. Заголовок объявляется через `LiveRegionMode.Polite`. Отсчёт работает на видимом экране только при назначенном повторе. Прогресс проверки и полного поиска общий. Значение 100% появляется при завершении операции.
   - В деталях выбор хранится по пакету и правилу. Проблемные цели идут первыми. Для непроверенных результатов используется нейтральный цвет, для частичных результатов и ограничений — предупреждение (единая модель `serviceTone` / `serviceMessage` / `serviceLabel` для главной, деталей и онбординга). Зелёный цвет при первой настройке сети требует подтверждения всех показанных сервисов; при частичном результате онбординг явно перечисляет сервисы для последующей перепроверки. Успешный резерв получает отдельную подпись. Детали показывают `Retry-After` и фактический маршрут правила, а кнопка запуска называет проверяемую функцию.
3. **Профили (`ProfilesScreen`):** слоёный стек доменных профилей с приоритетом сверху вниз (`▲`/`▼`), гейтинг дополнительных/пользовательских профилей при отсутствии внешнего узла, реальные индикаторы статуса правил, создание/удаление пользовательских профилей, редактор доменных правил (`Domains`, `CIDR`, `Node`/`Block`, `QUIC:443`), переключатель `RulePrecedenceMode`, сухой прогон домена (`Domain route dry-run`) и переход к ручным правилам приложений.
4. **Приложения (`AppsScreen`, ручной подэкран из Профили / Защита):** баннер «только вручную» (исключён из автоподбора) + активный приоритет конфликтов, область перехвата, фильтры правил, настройка per-app **DNS override** (`Inherit` / `System DNS` / `Quad9` / `AdGuard` / `Custom DoH`), кнопка «Что произойдёт?» (`nativePreviewRoute`) и `ModalBottomSheet` редактирования правила приложения.
5. **Узлы (`ConnectionsScreen`):** верхняя кнопка **«Проверить все»** (проверяет и отключённые узлы с сохранением результата и бейджа `Отключён`), список по приоритету с переключателями, индикаторы отсутствующих секретов Keystore, редактор узлов (включая **`WSS Relay`** с URL `wss://...`, опциональным Bearer-токеном в Keystore, SNI override и внешним DPI desync) и импорт `.conf`/URI/`wss://` + SAF.
6. **Защита (`ProtectionScreen`):** режимы Kill Switch, статусы Always-on/Lockdown, настройка DNS (`Tunnel`, `DoH`, `DoT`, `Plain UDP`) с отдельной политикой резерва (`Strict`, `Balanced`, `Max availability`), IPv6, LAN, автозапуск, переход к **ручным правилам приложений** и в **Центр приватности и согласия**.
7. **Экран восстановления (`RecoveryScreen`) и Центр приватности (`PrivacyCenterScreen`):** при `NeedsRecovery` открывается сценарий без автозапуска VPN с сохранением исходных данных; Центр приватности управляет автообновлениями, фоновым автоподбором, внешним Telegram CF Relay и памятью сетей.
8. **Система и Разработка (`SystemScreen` + `DeveloperSection`):** иерархический Settings Hub вместо тесных табов (`Главная настроек`, `Приватность и данные`, `Сеть и DPI`, `Диагностика и журнал`, `Профили и импорт`, `Обновления и о приложении`) + раздел `Разработка`.
9. **Единая проекция поверхностей (`BootfiSurfaceProjection`):** `HomeScreen`, приватное уведомление Android (`VISIBILITY_PRIVATE`), обезличенная публичная версия на экране блокировки (`setPublicVersion`) и Quick Settings Tile синхронно отражают состояние и фазы применения ревизий.

В редакторе HTTPS-прокси `QuietSwitchRow` для CONNECT-UDP по умолчанию выключен и скрыт у других типов узлов. У включённого узла подпись содержит `+ UDP`. В деталях диагностики каждая проверенная версия QUIC занимает отдельный элемент строки. Отсутствие данных обозначается `?`, ответ о версиях обозначается `VN`, подтверждённый TLS и статус HTTP/3 показаны раздельно.

## Доступность и локализация

- Поддержка масштабного шрифта, минимальных областей нажатия `>= 44–48.dp`, выбор языка приложения (`Как на устройстве` / `Русский` / `English`, [`BootfiLocaleHelper`](android/app/src/main/java/org/bootfi/android/data/BootfiLocaleHelper.kt)), переведённый слой ошибок [`BootfiErrorTranslator`](android/app/src/main/java/org/bootfi/android/data/BootfiErrorTranslator.kt) и полная локализация: английский по умолчанию ([`values/strings.xml`](android/app/src/main/res/values/strings.xml)) и русский ([`values-ru/strings.xml`](android/app/src/main/res/values-ru/strings.xml)).
