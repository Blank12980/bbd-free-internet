# Вклад в проект (Contributing)

Мы рады сообщениям об ошибках, улучшениям кода, тестов и документации для **BootFI**.

## Порядок работы

1. Создайте форк репозитория и работайте в отдельной ветке от `main`.
2. Перед отправкой Pull Request обязательно убедитесь, что проходят локальные проверки:
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`
   - `.\android\gradlew.bat -p android testDebugUnitTest lintDebug assembleDebug`
   - `python scripts/audit-apk.py android/app/build/outputs/apk/debug/app-debug.apk`
   - `python scripts/check-repo-hygiene.py`
3. Не добавляйте в коммит локальные временные файлы, приватные ключи, `.apk`/`.keystore` и отладочные логи.
4. Убедитесь, что все новые зависимости соответствуют политике лицензий в [deny.toml](deny.toml) (`MIT`, `Apache-2.0`, `BSD`, `ISC`).

## Соглашения по коду

- В Rust-workspace запрещены `unwrap()` и `expect()` в рабочем коде (`clippy::unwrap_used`, `clippy::expect_used`).
- Любые сетевые изменения требуют соблюдения инварианта `protectSocket(fd)` до `connect()` и тестов в `bootfi-bench`.
- Все строки интерфейса Android выносятся в `values/strings.xml` (RU) и `values-en/strings.xml` (EN).
