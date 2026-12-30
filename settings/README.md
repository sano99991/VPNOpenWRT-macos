# Пакет настроек и правил (`settings/`)

Это исполняемая спецификация значений по умолчанию и семантики правил, а не каталог `%APPDATA%`/`%ProgramData%` установленного приложения. Runtime-файлы создаёт будущее приложение; здешние JSON читаются валидатором и должны быть перенесены в код как начальные значения и тестовые векторы.

## Состав

| Файл | Что задаёт |
|---|---|
| `app.defaults.json` | интерфейс (ru/en, тема, трей и его меню), автозапуск (`launchAtLogin=false`), поведение при входе, маршрутизация по умолчанию (общий выключатель выкл., `unmatched=direct`, `failClosedPerConnection=true`), переподключение, уведомления, подписки, журнал |
| `network.defaults.json` | движок sing-box/TUN, адреса TUN, bypass частных диапазонов, DNS (`remote`/`direct`/на правило), IPv6 (`block`/`tunnel`), fail-closed и WFP-guard, порядок arm/disarm |
| `service.defaults.json` | служба LocalSystem (`delayed-auto`, восстановление при сбое), DACL, IPC-команды, состояние сессии без секретов, DPAPI, очистка при disable/exit/uninstall |
| `routing/routing.defaults.json` | пустой стартовый профиль `default`, политика компиляции и разрешения конфликтов, правила импорта/экспорта |
| `routing/lists.catalog.json` | 30 логических готовых списков с RU/EN названиями, типом и проверенным источником (v2fly domain-list или Throne rule-set) |
| `routing/test/fixture-lists.json` | минимальные материализованные подмножества списков для reference-тестов (suffix и exact-паттерны) |
| `routing/profiles/01-work-and-ai.json` | пример: AI и рабочий сайт через WireGuard, GitHub/документация через OpenVPN, остальное напрямую |
| `routing/profiles/02-personal-and-block.json` | пример: соцсети/видео через VLESS, мессенджер через WireGuard, реклама блокируется, банк напрямую |
| `routing/profiles/03-precedence-and-ip.json` | учебный профиль для специфичности доменов, IP-префиксов, равенства приоритетов и конфликтов |
| `routing/export/rules-export.example.json` | пример экспорта правил: `containsSecrets=false`, только символьные слоты подключений и id списков |
| `routing/test/check-address.cases.json` | 23 кейса «Проверить адрес» и 3 набора ожидаемых конфликтов |
| `schemas/routing-profile.schema.json` | JSON Schema draft 2020-12 для `vpnopenwrt/routing-profile@1` |
| `schemas/rules-export.schema.json` | JSON Schema для `vpnopenwrt/rules-export@1` |
| `mappings/happ-to-app.json` | происхождение ключей Happ 4.5.3 (624): ключ, смысл, куда перенесён, что отброшено, уровень доказательства |
| `mappings/throne-to-app.json` | значения Throne 1.4.7: установленное значение, upstream default, целевое значение и действие |
| `tools/rule_engine.py` | dependency-free reference-реализация нормализации, приоритетов, конфликтов, `check_address`, псевдокомпиляции route и lookup |
| `tools/validate_package.py` | самопроверка всего пакета |

## Запуск проверки

Из любого каталога:

```powershell
py -3 settings/tools/validate_package.py
```

Валидатор использует только стандартную библиотеку Python и возвращает код 0 при успехе. Сейчас он выполняет 47 проверок/групп (15 JSON-файлов + 6 групп проверок + 23 кейса «Проверить адрес» + 3 набора конфликтов) и печатает:

```text
[ok] parsed 15 JSON files
[ok] defaults: startup/tray, TUN/DNS/IPv6/fail-closed, service/DPAPI
[ok] list catalog: 30 lists; fixture: 30 lists
[ok] routing defaults and 3 example profiles
[ok] rules export example: valid, containsSecrets=false, no credential fields or URLs
[ok] check-address cases: 23 passed (reference engine + compiled tiers)
[ok] conflict cases: 3 profiles passed
OK: package is consistent (47 checks/groups executed).
```

Число JSON-файлов и списков в fixture выводится из файлов; при добавлении файлов пересчитайте ожидания в `docs/TEST-PLAN.md`, если они там указаны.

## Правила модели

- **Профиль** (`vpnopenwrt/routing-profile@1`): `id`, локализованное `name {ru,en}`, `defaultTarget`, `connectionSlots`, `rules`. Неизвестные поля запрещены (`additionalProperties: false`).
- **Слот подключения**: `ref` + необязательные `label`, `suggestedType`, `note`. Слот — символ, а не подключение: в файле нет ни одного параметра сервера.
- **Правило**: `id`, локализованное `name`, `enabled`, `target`, `addresses {domains, readyLists, ipCidrs}`. Включённое правило обязано иметь хотя бы один адрес.
- **Цель**: `{"kind":"connection","connectionRef":"..."}` (ссылка на объявленный слот), `{"kind":"direct"}` или `{"kind":"block"}`.
- **Домены**: обычное имя (lowercase, IDNA/ACE, одна точка в конце отбрасывается). Запрещены URL с путём/портом, пробелы, IP-литералы и односоставные имена. Паттерн покрывает сам хост и все поддомены; exact-паттерны существуют только внутри материализованных готовых списков.
- **IP/CIDR**: IPv4 или IPv6, канонизируются к сетевому адресу; допустимы в расширенном режиме.
- **Готовые списки** ссылаются на `lists.catalog.json`; при компиляции они материализуются в suffix/exact-паттерны и принадлежат ссылающемуся правилу.

Точная семантика приоритетов, конфликтов, DNS и IPv6 — в `docs/RULES-DNS-AND-IPV6.md`.

## Что гарантирует валидатор

1. Все `*.json` в `settings/` синтаксически корректны.
2. Дефолты соответствуют ТЗ: `launchAtLogin=false`, `minimizeToTray=true`, пункты трея `open`/`toggle_routing`/`exit`, `unmatched=direct`, `failClosedPerConnection=true`, TUN `autoRoute+strictRoute`, DNS на правило, IPv6 `block|tunnel`, UI без прав администратора, служба LocalSystem с recovery, pipe IPC, DPAPI, состояние без секретов.
3. Каталог списков содержит уникальные id, RU/EN имена и источник; fixture ссылается только на известные id.
4. Каждый пример профиля проходит модель, не содержит секретов; `routing.defaults.json` содержит пустой профиль `default`, совпадающий с `activeProfile`.
5. Экспорт валиден, `containsSecrets=false`, не содержит полей-секретов и URL-схем подключений/подписок; после оборачивания в профиль даёт валидный профиль.
6. Все 23 кейса `check_address` совпадают с ожидаемыми стадией, id правила и целью; для кейсов без `resolvedIp` то же самое подтверждает скомпилированная псевдо-таблица (`compile_route` + `lookup_compiled`). Для кейса с `resolvedIp` проверяется переход к IP-правилу после отсутствия доменного совпадения.
7. Все 3 набора конфликтов дают ровно ожидаемые пары правил, а примеры адресов имеют ожидаемого победителя.

## Безопасность и гигиена

- Пакет **не содержит секретов**. Валидатор ищет запрещённые ключи (`password`, `private_key`, `preshared_key`, `secret`, `token`, `uuid`, `subscription_url` и др.) и URI-схемы (`vless://`, `vmess://`, `ss://`, `trojan://`, `wireguard://`, `http(s)://` и др.) в профилях и экспорте.
- Не добавляйте в примеры реальные домены своих рабочих сетей, публичные ключи, UUID, короткие id, PSK, логины, ссылки подписок или содержимое `.conf`/`.ovpn`.
- Валидатор — «стоп-кран» для сопровождающих, а не единственная защита продукта. Runtime-экспорт в C++ должен сериализовать только разрешённые поля по схеме (allow-list), а не фильтровать строки чёрным списком.
- Не копируйте сюда `subs.db`, `config/throne.db`, пользовательские профили, реестр Happ/Throne, ресурсы или бинарники этих продуктов. См. `docs/HAPP-THRONE-SETTINGS.md`.

## Как менять пакет

1. Меняете значение или профиль — сначала определите, это дефолт продукта, тестовый вектор или происхождение из другого продукта.
2. Схемы и `rule_engine.py` — эталон семантики; `validate_package.py` должен проверять новые инварианты, а не только синтаксис.
3. После любого изменения запускайте `py -3 settings/tools/validate_package.py`, затем сверяйте затронутые документы (`docs/*.md`), особенно таблицы требований и маппинги.
4. Если меняется значение по умолчанию из ТЗ, меняйте `app.defaults.json`/`network.defaults.json`/`service.defaults.json` и проверки в валидаторе одновременно; иначе пакет станет противоречивым.

## Чего здесь нет

- Runtime-файлов `%LOCALAPPDATA%\VPNOpenWRT\`, `%ProgramData%\VPNOpenWRT\`, реестра и задач планировщика.
- Готового `config.json` sing-box, ключей, сертификатов, паролей и ссылок подписок.
- Исходников C++/Qt, Go-патчей ядра и сборочных скриптов.
- Реализации криптографии: DPAPI применяет будущее приложение, а не JSON-файлы.
