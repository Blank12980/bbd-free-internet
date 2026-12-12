## Описание изменений

Кратко опишите, что сделано и зачем.

## Чеклист перед ревью

- [ ] `cargo fmt --all -- --check` и `cargo clippy --workspace --all-targets -- -D warnings` пройдены
- [ ] `cargo test --workspace` и `cargo run -p bootfi-bench` пройдены
- [ ] `.\android\gradlew.bat -p android testDebugUnitTest lintDebug assembleDebug` пройдены
- [ ] `python scripts/check-repo-hygiene.py` пройден
- [ ] При изменении публичного поведения или команд обновлена документация (`README.md`, `PASSPORT.md`, `CHANGELOG.md` и др.)
