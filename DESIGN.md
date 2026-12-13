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

- Пресеты: Моно (`#71717A`), Синий (`#2563EB`), Изумруд (`#10B981`), Янтарь (`#D97706`), **Индиго (`#6366F1`, выбран по умолчанию)**, Кармин (`#DC2626`), Бирюза (`#0D9488`), а также произвольный ползунок оттенка и поле Hex.
- `BootfiContrastSolver` вычисляет `accent`, `onAccent`, `accentFg`, `accentSoft`, `accentBorder`, гарантируя минимальный контраст `4.5:1` в `light`/`dark` и `7.0:1` в `light-hc`/`dark-hc`.

## Типографика и сетка

- Определены в `Type.kt` (`headlineMedium` 25sp SemiBold, `headlineSmall` 22sp SemiBold, `titleMedium` 16sp SemiBold, `bodyMedium` 14sp Regular, `labelMedium` 12sp Medium, `labelSmall` 11sp uppercase + `BootfiMonoStyle` с `tnum`).
- Адаптивная навигация: на узких экранах `< 600.dp` — 4 вкладки `NavigationBar` (`Главная`, `Приложения`, `Узлы`, `Защита`) + кнопки TopBar (`Оформление`, `Система`); на планшетах `>= 600.dp` — `NavigationRail` с закреплённой внизу вкладкой `Система`.

## Основные компоненты и состояния (`CommonComponents.kt`, `QuietFeedback.kt`)

- **`BootfiLogo`:** векторная эмблема [`ic_bootfi_logo.xml`](android/app/src/main/res/drawable/ic_bootfi_logo.xml) (`fillType="evenOdd"`) без внешнего кольца/кружка (`MainActivity`, `OnboardingScreen`, `HomeScreen`, `DeveloperSection`, `SystemScreen`).
- **`QuietRow` / `QuietSwitchRow` / `QuietSectionHeader`:** плоские строки (`minHeight = 54.dp`) с разделителями `HorizontalDivider`.
- **`QuietAlertStrip` (`WarningBanner`):** левая цветная полоса (`3.dp` / `4.dp`) для ошибок валидации, офлайн (`BaseNetworkLost`), Captive Portal (с `QuietProgressBar` 5 мин), Private DNS и предупреждений Lockdown.
- **`BootfiToastHost`:** стек до `3` плоских уведомлений с 4 семантическими тонами (`NEUTRAL`, `OK`, `WARN`, `ERR`), `Undo`-действиями (удаление узла/профиля, блокировка приложения, остановка VPN) и кнопкой закрытия `>=44.dp`.
- **`TopProgressHairline`, `QuietSpinner`, `QuietProgressBar` и скелетоны:** `2.dp` верхняя полоса фоновых операций, индикатор последовательной проверки узлов и прогресс загрузки APK + проверки SHA-256, а также `HomeSkeleton`, `AppsSkeleton`, `NodesSkeleton` и `DiagnosticsSkeleton`.
- **`LockdownStopDialog`:** подтверждение остановки под Android Lockdown с кнопкой удержания `1.5 с` (`1500 ms` заполнение / `200 ms` откат) и кнопкой «Остановить всё равно».

## Карта экранов

1. **Онбординг (`OnboardingScreen`):** 5 плоских шагов настройки с сегментированной полосой прогресса, кнопкой «Пропустить» и манифестом («Это приложение — шаг к свободному интернету и протест против регуляторов»), выбором готовой конфигурации без прокси или своего узла, области перехвата, Kill Switch + Quad9 DoH и переключателем автономного подбора стратегий перед запуском.
2. **Главная (`HomeScreen`):** hero-эмблема `84.dp`, единый статус и краткая причина, кнопка запуска/остановки (`48.dp` pill), интерактивный блок **«Автоподбор стратегий»** (стриминговый прогресс `0–100%`, этап, таймер, кнопка «Остановить», инкрементально обновляемые кликабельные чипы сервисов `YouTube` / `Telegram` / `Discord` / `WhatsApp` с деталями при нажатии) и двухколоночная раскладка на планшетах (`Потоки`, `Трафик ↑ / ↓`, `Область`, `Always-on / Lockdown`, `Профиль`, `Маршруты и узлы`).
3. **Приложения (`AppsScreen`):** область перехвата, поиск, фильтры правил, скелетон/пустое состояние и `ModalBottomSheet` редактирования правила приложения, привязки узла и профиля качества.
4. **Узлы (`ConnectionsScreen`):** список по приоритету с переключателями, последовательная проверка всех узлов с полосой прогресса, реальные бейджи доступности сервисов (`Доступен` / `Частично X/Y` / `Недоступен` и пилюли по сервисам для `LocalCompat`), индикаторы отсутствующих секретов при импорте или блокировке Keystore (`Требуется ключ`), `ModalBottomSheet` деталей узла (`declared` vs `verified`, реальный список проверки сервисов, ▲/▼, удаление с `Undo`), `ModalBottomSheet` редактора узла (глазок для Keystore-секретов с явным статусом сохранённости и сворачиваемые параметры WireGuard) и `ModalBottomSheet` импорта `.conf`/URI + SAF с ограниченным чтением `BoundedDocumentIo`.
5. **Защита (`ProtectionScreen`):** режимы Kill Switch, статусы Always-on/Lockdown, настройка DNS (`Tunnel`, `DoH`, `DoT`, `Plain UDP`) с валидацией, IPv6, LAN и автозапуск.
6. **Экран восстановления (`RecoveryScreen`) и защитный откат:** при `NeedsRecovery` (повреждение контейнера, неподдерживаемая `schema_version` или блокировка Keystore) открывается отдельный сценарий без автозапуска VPN с сохранением исходных данных и явным выбором пользователя («Восстановить копию» с таблицей сравнений, «Создать новый отдельно», «Выбрать другой профиль» или «Оставить VPN выключенным»). В разделе профилей откат к подтверждённой ревизии, ослабляющий ограничения приватности/безопасности (`PolicyStrictnessGuard`), требует явного подтверждения через `AlertDialog`.
7. **Система и Разработка (`SystemScreen` + `DeveloperSection`):** иерархический Settings Hub вместо тесных табов (`Главная настроек` с живыми подзаголовками, выбором **Оформления** и **Языка интерфейса**, а на ширине `>= 680.dp` — двухпанельный список + детали; переходы в разделы `Сеть и DPI` с Wave 1/Wave 2 чипами стратегий, диалогом-предупреждением для `MANUAL` и отдельной карточкой черновика `CfProxyRefreshDraft` с diff-предпросмотром `+N / -M` до применения; `Диагностика и журнал` с быстрой и полной DPI/TCP/TLS/QUIC-проверкой, отменой и обезличенным диагностическим отчётом по уровням `Minimal` / `Standard` / `Extended`; `Профили и импорт` со 3-сторонним предложением обновления пресета и выбором режима импорта; `Обновления и о приложении`) + раздел `Разработка` (включается по умолчанию в `debug` и 7 нажатиями по версии: инъектор UI-состояний и задержек, предпросмотр уведомления Android & Quick Tile из `BootfiSurfaceProjection`, предпросмотр и копирование/отмена сборки диагностического отчёта без подмены на профиль, телеметрия Rust/JNI и `TunSignatureHash`, dry-run проверяльщик `PolicyDryRunEvaluator`, Slow-Mo `4×`, Reduced Motion, границы touch-target `≥44dp`).
8. **Единая проекция поверхностей (`BootfiSurfaceProjection`):** `HomeScreen`, приватное уведомление Android (`VISIBILITY_PRIVATE`), обезличенная публичная версия на экране блокировки (`setPublicVersion`) и Quick Settings Tile синхронно отражают состояние (`RUNNING`, `STARTING`, `RECONFIGURING`, `STOPPING`, `AWAITING_PERMISSION`, `DEGRADED`, `ERROR`, `STOPPED`) и фазы применения ревизий (`SAVED_STOPPED` → `APPLYING` → `APPLIED_UNVERIFIED` → `OBSERVING` → `CONFIRMED` / `FAILED`).

## Доступность и локализация

- Поддержка масштабного шрифта, минимальных областей нажатия `>= 44–48.dp`, выбор языка приложения (`Как на устройстве` / `Русский` / `English`, [`BootfiLocaleHelper`](android/app/src/main/java/org/bootfi/android/data/BootfiLocaleHelper.kt)), переведённый слой ошибок [`BootfiErrorTranslator`](android/app/src/main/java/org/bootfi/android/data/BootfiErrorTranslator.kt) и полная локализация: английский по умолчанию ([`values/strings.xml`](android/app/src/main/res/values/strings.xml)) и русский ([`values-ru/strings.xml`](android/app/src/main/res/values-ru/strings.xml)).
