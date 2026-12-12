# BootFI · Дизайн-система и архитектура UI («Quiet Pure»)

## Визуальные токены

BootFI использует минималистичную систему **Quiet Pure** поверх Material 3 (`android/app/src/main/java/org/bootfi/android/ui/theme/`): плоские поверхности с тонкими разделителями (`1.dp` в обычных темах, `1.5.dp` в контрастных), **4 темы оформления** и настраиваемый акцентный цвет с автоматической подгонкой контрастности (`BootfiContrastSolver`: `>= 4.5:1` AA и `>= 7.0:1` AAA).

| Роль / Тема | Светлая (`light`) | Светлая контрастная (`light-hc`) | Тёмная (`dark`) | Тёмная контрастная (`dark-hc`) |
| --- | --- | --- | --- | --- |
| `bg` / `surface` | `#FFFFFF` / `#F6F7F9` | `#FFFFFF` / `#FFFFFF` | `#0E1013` / `#15181D` | `#000000` / `#000000` |
| `fg` / `fgMuted` | `#111317` / `#5B626E` | `#000000` / `#18181B` | `#ECEEF2` / `#929BA8` | `#FFFFFF` / `#E4E4E7` |
| `border` / толщина | `#E5E7EB` / `1.dp` | `#000000` / `1.5.dp` | `#232831` / `1.dp` | `#E4E4E7` / `1.5.dp` |
| `okFg` / `okBg` | `#15803D` / `#F0FDF4` | `#005A2B` / `#FFFFFF` | `#4ADE80` / `#102418` | `#5CFF9D` / `#000000` |
| `warnFg` / `warnBg` | `#B45309` / `#FFFBEB` | `#6B3600` / `#FFFFFF` | `#FBBF24` / `#261C0B` | `#FFD447` / `#000000` |
| `errFg` / `errBg` | `#B91C1C` / `#FEF2F2` | `#990000` / `#FFFFFF` | `#F87171` / `#2B1214` | `#FF8585` / `#000000` |

### Настраиваемый акцентный цвет (`Color.kt`, `AppearanceSheet.kt`)

- Пресеты: Моно (`#71717A`), Синий (`#2563EB`), Изумруд (`#10B981`), Янтарь (`#D97706`), Индиго (`#6366F1`), Кармин (`#DC2626`), Бирюза (`#0D9488`), а также произвольный ползунок оттенка и поле Hex.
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

1. **Онбординг (`OnboardingScreen`):** 5 плоских шагов прозрачной настройки (эмблема `80.dp` без кольца, область перехвата, локальная совместимость / внешний узел, Kill Switch, готовность к запуску).
2. **Главная (`HomeScreen`):** hero-эмблема `84.dp`, единый статус и краткая причина, кнопка запуска/остановки (`48.dp` pill), двухколоночная раскладка на планшетах (`Потоки`, `Трафик ↑ / ↓`, `Область`, `Always-on / Lockdown`, `Профиль`, `Маршруты и узлы`).
3. **Приложения (`AppsScreen`):** область перехвата, поиск, фильтры правил, скелетон/пустое состояние и `ModalBottomSheet` редактирования правила приложения, привязки узла и профиля качества.
4. **Узлы (`ConnectionsScreen`):** список по приоритету с переключателями, последовательная проверка всех узлов с полосой прогресса, `ModalBottomSheet` деталей узла (`declared` vs `verified`, ▲/▼, удаление с `Undo`), `ModalBottomSheet` редактора узла (глазок для Keystore-секретов и сворачиваемые параметры WireGuard) и `ModalBottomSheet` импорта `.conf`/URI + SAF.
5. **Защита (`ProtectionScreen`):** режимы Kill Switch, статусы Always-on/Lockdown, настройка DNS (`Tunnel`, `DoH`, `DoT`, `Plain UDP`) с валидацией, IPv6, LAN и автозапуск.
6. **Система и Разработка (`SystemScreen` + `DeveloperSection`):** 4 пользовательские подвкладки (`Журнал`, `Сеть`, `Профили`, `Обновления`) + подвкладка `Разработка` (включается по умолчанию в `debug` и 7 нажатиями по версии: инъектор UI-состояний и задержек, предпросмотр уведомления Android & Quick Tile, телеметрия Rust/JNI и `TunSignatureHash`, dry-run проверяльщик `PolicyDryRunEvaluator`, Slow-Mo `4×`, Reduced Motion, границы touch-target `≥44dp`).

## Доступность и локализация

- Поддержка масштабного шрифта, минимальных областей нажатия `>= 44–48.dp` и полного перевода на русский ([`values/strings.xml`](android/app/src/main/res/values/strings.xml)) и английский ([`values-en/strings.xml`](android/app/src/main/res/values-en/strings.xml)).
