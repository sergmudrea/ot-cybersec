# ot-cybersec — Многоуровневая оборона OT/ICS

[![CI](https://github.com/sergmudrea/ot-cybersec/actions/workflows/ci.yml/badge.svg)](https://github.com/sergmudrea/ot-cybersec/actions/workflows/ci.yml)

*English version (primary): [README.md](README.md)*

**Оборонительный** плейбук для промышленных сред (OT/ICS), построенный против
класса современных **offensive-фреймворков на базе ИИ**: децентрализованных C2-«роёв»
(варианты через fronting-прокси и через dead-drops), самоэволюционирующих петель
атака/защита и автономных ИИ-агентов.

Принцип осознанный: **не гоняться за инструментами, а убивать возможности.**
Инструмент мутирует; нужные ему возможности (дотянуться до оператора, выполниться на
хосте, пивотить, уходить от сигнатур, действовать автономно) — нет. Защита привязана к
классам возможностей и выстроена от самого грубого и сильного контроля вверх.

> Область: **только оборона.** Threat model, архитектурные рекомендации, чек-листы
> хардненинга, логика детекта, политика governance и IR-плейбуки. Offensive-инструментов нет.

## Классы возможностей, от которых защищаемся

- **CC-1** Скрытый C2 через легитимные каналы (WSS/443 fronting, DNS TXT, Gist/paste, боты мессенджеров)
- **CC-2** Fileless / in-memory агенты с самоуничтожением
- **CC-3** Внутренний пивотинг / латеральное движение (SOCKS5, туннели)
- **CC-4** Мутация под уход от сигнатур (генетика / самоэволюция)
- **CC-5** Автономные решения без человека в контуре
- **CC-6** Оркестрация через ИИ/LLM
- **CC-7** Out-of-band RF / BLE — скрытый канал и меш (обходит проводные L1/L2)

## Модель слоёв (нижние слои делают больше работы)

| Слой | Контроль | Главная задача |
|---|---|---|
| **L0** | [Физическая изоляция / air-gap](docs/layer-0-physical-isolation.md) | Убрать путь. Кабель, data diode, дисциплина носителей. |
| **L1** | [Сегментация сети](docs/layer-1-network-segmentation.md) | Purdue + зоны и кондуиты IEC 62443; стоп латеральному движению. |
| **L2** | [Контроль egress и отказ C2](docs/layer-2-egress-c2-denial.md) | Default-deny исходящего; бьём TLS-fronting, DNS/dead-drop C2. |
| **L3** | [Хардненинг хостов и allowlisting](docs/layer-3-host-hardening.md) | Default-deny исполнения; душим fileless/self-destruct. |
| **L4** | [Поведенческий детект](docs/layer-4-behavioral-detection.md) | Spec-based бейзлайн протоколов; бьём мутацию «нормой». |
| **L5** | [Governance автономных агентов](docs/layer-5-autonomous-agent-governance.md) | Человек в контуре на необратимом; least authority; аудит. |
| **L6** | [Мониторинг, IR и устойчивость](docs/layer-6-monitoring-ir-resilience.md) | Off-host улики; OT-безопасный отклик; восстановление, учения. |
| **L7** | [Governance, люди и программа](docs/layer-7-governance-people-program.md) | *Поддерживающий слой:* CSMS/62443, NIS2, люди и культура, цепочка поставок, threat intel, purple teaming. |

Начать: [Threat model](docs/00-threat-model.md) →
[Матрица угроза→защита](docs/threat-defense-matrix.md) → слои по порядку.

## Что в репозитории (полный состав)

### `docs/` — плейбук
- [`00-threat-model.md`](docs/00-threat-model.md) — пять эталонных противников → шесть классов возможностей; структурное преимущество защитника в OT.
- [`layer-0…`](docs/layer-0-physical-isolation.md) … [`layer-7…`](docs/layer-7-governance-people-program.md) — восемь слоёв (L0–L6 технические контроли; L7 — поддерживающий программный слой).
- [`threat-defense-matrix.md`](docs/threat-defense-matrix.md) — матрица «возможность × слой» + на каком слое умирает каждый противник.
- [`attack-ics-mapping.md`](docs/attack-ics-mapping.md) — контроли и детекты, сопоставленные с техниками MITRE ATT&CK for ICS.
- [`threat-rf-ble.md`](docs/threat-rf-ble.md) — CC-7: беспроводной скрытый канал/меш (BLE) — слепая зона, которую проводные сегментация/egress не видят.
- [`ir-playbooks/`](docs/ir-playbooks/) — шесть OT-безопасных IR-рунбуков:
  - [IR-01 Fronted C2 с инженерной станции](docs/ir-playbooks/ir-01-fronted-c2-from-ews.md) (CC-1)
  - [IR-02 DNS-TXT dead-drop C2](docs/ir-playbooks/ir-02-dns-txt-deaddrop.md) (CC-1)
  - [IR-03 Пивот через кондуит](docs/ir-playbooks/ir-03-conduit-pivot.md) (CC-3)
  - [IR-04 Fileless-агент с самоуничтожением](docs/ir-playbooks/ir-04-fileless-selfdestruct-agent.md) (CC-2)
  - [IR-05 Автономное/несанкционированное воздействие на процесс](docs/ir-playbooks/ir-05-autonomous-action-attempt.md) (CC-5)
  - [IR-06 RF / BLE скрытый канал и меш](docs/ir-playbooks/ir-06-rf-ble-covert-channel.md) (CC-7)

### `detections/` — стартовая логика детекта (настраивать под свой бейзлайн)
- `sigma/` — правила на хост/идентичность: [новая персистентность](detections/sigma/new_persistence_frozen_host.yml), [запуск LOLBin](detections/sigma/lolbin_exec_on_hmi.yml), [листенер/egress пивота](detections/sigma/new_outbound_listener_socks_pivot.yml).
- `suricata/` — [эвристики egress/C2](detections/suricata/egress-c2-heuristics.rules): редкий/пустой SNI, объём DNS-TXT, dead-drop категории, длинный flow-beacon.
- `rf/` — [RF/BLE-мониторинг](detections/rf/README.md): бейзлайн спектр-сенсора под CC-7 (новое радио, периодическое advertising, GATT-всплески, меш, фрагментация); подаётся в конвейер как события `type:"ble"`.
- `zeek/` — [заметки по бейзлайну](detections/zeek/README.md) + рабочие `scripts/`:
  - [`modbus-baseline.zeek`](detections/zeek/scripts/modbus-baseline.zeek) — allowlist пар+функций, флаг write/program (ядро Zeek).
  - [`s7comm-monitor.zeek`](detections/zeek/scripts/s7comm-monitor.zeek) — S7 stop/start CPU, загрузка блоков, не-EWS источник (нужен `icsnpp-s7comm`).
  - [`opcua-monitor.zeek`](detections/zeek/scripts/opcua-monitor.zeek) — SecurityMode=None, Write/Call, бейзлайн пар (нужен `icsnpp-opcua-binary`).
  - [`beacon-scoring.zeek`](detections/zeek/scripts/beacon-scoring.zeek) — детект C2-биконов из conn.log, работает по шифрованному трафику (ядро Zeek).

### `policies/` — артефакты governance (L5)
- [`agent-authority-policy.example.yaml`](policies/agent-authority-policy.example.yaml) — роли агентов с least authority, человек в контуре на необратимом, изоляция внешних моделей.
- [`decision-audit-log.schema.json`](policies/decision-audit-log.schema.json) — неизменяемая append-only запись на каждое действие.

### `checklists/`
- [`level-0-airgap-checklist.md`](checklists/level-0-airgap-checklist.md) — аудит изоляции/air-gap.
- [`iec62443-zones-conduits.md`](checklists/iec62443-zones-conduits.md) — чек-лист дизайна зон и кондуитов.
- [`rf-ble-hygiene-checklist.md`](checklists/rf-ble-hygiene-checklist.md) — радиогигиена и мониторинг (CC-7).

### `ai-defender/` — ИИ-отражатель
Слой автоматики для L4/L6 под управлением L5. Делает детект→корреляцию→триаж, готовит черновик инцидента + рекомендованный ответ и крутит цикл обучения; человек одобряет и контролирует. Части взаимодействуют и улучшаются:

```
телеметрия → конвейер (triage) → advisor (оценка) → очередь одобрения → ЧЕЛОВЕК
                                                          │               │
       тюнинг (одобряет человек) ← learn ← решения ◄──────┘               ▼
                                                   эскалация (почта), если молчат и нагнетает
```

- [`docs/ai-defender.md`](docs/ai-defender.md) — архитектура: поэтапная автономия, гибридная локальная/внешняя модель с fail-closed data-class gate, конвейер, цикл взаимодействия/обучения, обогащение через поиск, эскалация по почте и модель угроз самого ИИ (телеметрия — данные, не инструкции).
- [`skills/advisor/`](ai-defender/skills/advisor/SKILL.md) — фаза 1, советник (alert-only; рекомендует, не исполняет).
- [`skills/binary-triage/`](ai-defender/skills/binary-triage/SKILL.md) — снять и реверснуть подозрительный бинарник; вердикт для человека.
- [`skills/enrichment/`](ai-defender/skills/enrichment/SKILL.md) — внешний threat-intel / веб-поиск **только по обезличенным индикаторам**.
- [`skills/auto-containment/`](ai-defender/skills/auto-containment/SKILL.md) — фаза 2, роадмап (ограниченный контейнмент в IDMZ).
- [`config/`](ai-defender/config/model-backend.example.yaml) — бэкенд модели + конвейер (обогащение, эскалация, обучение); [`schemas/`](ai-defender/schemas/approval-queue-item.schema.json) — элемент очереди, [эскалация](ai-defender/schemas/escalation-notice.schema.json), [предложение тюнинга](ai-defender/schemas/tuning-proposal.schema.json).
- [`prototype/`](ai-defender/prototype/README.md) — рабочий цикл на **Rust**: `triage` / `escalate` / `learn`. Обучение не применяется само (одобряет человек); эскалация шлёт письмо, но не трогает OT.
- [`deploy/`](ai-defender/deploy/) + [`docs/deployment.md`](docs/deployment.md) — runbook развёртывания (один комп → ферма), подключение локальной модели, эскалация через systemd.

### `onepager/` — executive-бриф для клиентов
- [`onepager/index.html`](onepager/index.html) — автономный one-pager (печать в PDF): угроза, восемь слоёв, что делает OtSec. На GitHub Pages — по адресу `/onepager/`.

### корень
- [`init-repo.sh`](init-repo.sh) — локальный git init + push.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — область (только оборона), конвенции, CI, процесс PR.
- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — линт-гейты (YAML, JSON Schema, Sigma, ссылки) + информационные проверки Suricata/Zeek.
- [`_config.yml`](_config.yml) — конфиг GitHub Pages (Jekyll).

## Как этим пользоваться

1. Прочти threat model и матрицу — чтобы «почему» было понятно.
2. Иди по слоям снизу вверх. Основная масса этого класса угроз умирает на **L0–L2**.
3. `detections/` — это **отправные точки для настройки**: в OT настоящий детектор — твоя
   перечисленная «норма». Zeek-скрипты запусти с `learning=T` на чистом захвате, заморозь
   allowlist, затем `learning=F`.
4. `checklists/` гоняй как аудит; drift-проверки вшей в change control.
5. `ir-playbooks/` держи распечатанными и отработанными (tabletop + безопасные учения).

## Ключевые тезисы

- **Детерминизм — это оружие.** «Норма» OT мала, фиксирована и перечислима — allowlisting
  и детект аномалий здесь куда сильнее, чем в IT.
- **Positive вместо negative.** Allowlist (только хорошее) бьёт blocklist против мутации.
- **Трать бюджет внизу.** Возможность, убитая на L0–L2, делает верхние слои верификацией
  и эшелонированием, а не основной стеной.
- **Отклик ведёт безопасность процесса.** Приоритет OT: Safety → Availability → Integrity →
  Confidentiality. Контейнмент — на кондуите, память снимать до перезагрузки.

## Привязка к стандартам

IEC 62443 (зоны/кондуиты, уровни безопасности), NIS2, модель Purdue,
MITRE ATT&CK for ICS. Сопоставь контроли со своими обязательствами; маппинг на
техники — в [`docs/attack-ics-mapping.md`](docs/attack-ics-mapping.md).

## Сайт документации (GitHub Pages)

Живёт на **https://sergmudrea.github.io/ot-cybersec/** — **двуязычный (EN/RU)** лендинг
([`index.html`](index.html)) с переключателем языка, ссылками на английский и русский
плейбуки и executive-бриф (тоже EN/RU, на `…/onepager/`). Доки рендерятся через Jekyll
([`_config.yml`](_config.yml)). Включается в **Settings → Pages → Deploy from a branch →
`main` / `/ (root)`**; пересобирается при каждом push в `main`.

## Контрибьютинг

Оборонительные вклады приветствуются — см. [CONTRIBUTING.md](CONTRIBUTING.md). CI
(гейты YAML/JSON/Sigma/ссылки) должен проходить; offensive-инструменты вне области.

## Лицензия

MIT — см. [LICENSE](LICENSE). Материал «как есть»; адаптируй под свою оценку рисков и
требования безопасности. **Только для оборонительного использования.**
