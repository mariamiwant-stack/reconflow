# ReconFlow

**Endpoint discovery and WAF assessment pipeline for authorized engagements.**

ReconFlow принимает TXT/CSV со списком эндпоинтов, нормализует его в единый `endpoints.json`, запускает `nuclei` и `ffuf`, а затем собирает Markdown/JSON/CSV-отчёты. Отдельный PowerShell-модуль строит низкочастотную матрицу покрытия WAF.

`1.0.0` · Python 3.10+ · nuclei + ffuf · MIT

## Зачем

Разведка эндпоинтов обычно распадается на десяток ручных команд и файлов. ReconFlow фиксирует порядок стадий, ограничивает скоуп и складывает результаты в предсказуемую структуру.

## Возможности

- Разбор TXT и CSV, нормализация URL и путей.
- Фильтрация по хостам и типам эндпоинтов.
- Запуск `nuclei` по нормализованным целям.
- Запуск `ffuf` по каталогам и API.
- Отчёты в Markdown, JSON и CSV.
- Повторная сборка отчётов без повторного сканирования.
- Матрица покрытия WAF с обязательным подтверждением скоупа.

## Требования

- Python 3.10+.
- `nuclei` в `PATH`.
- `ffuf` в `PATH`.
- PowerShell 5.1+ для `.ps1`-модулей.

## Установка

```powershell
git clone https://github.com/mariamiwant-stack/reconflow.git
cd reconflow
python --version
nuclei -version
ffuf -V
```

Python-зависимостей нет. `pip install` не требуется.

## Быстрый старт

```powershell
Copy-Item .\examples\endpoints.sample.txt .\endpoints.txt
python scan.py -i .\endpoints.txt --parse-only
```

Проверьте `out\endpoints.json` и `out\nuclei_targets.txt`, затем запустите активную стадию:

```powershell
python scan.py -i .\endpoints.txt --allow-hosts example.com --yes
```

## Основные флаги

| Флаг | Назначение |
|------|------------|
| `-i, --input` | TXT/CSV со списком эндпоинтов |
| `-o, --out` | Каталог результатов, по умолчанию `out` |
| `--allow-hosts` | Ограничить активные запросы списком хостов |
| `--parse-only` | Только разобрать вход, сканеры не запускать |
| `--report-only` | Пересобрать отчёты из готовых артефактов |
| `--skip-nuclei`, `--skip-ffuf` | Пропустить стадию |
| `--severity` | Фильтр severity для nuclei |
| `--rate-limit`, `--threads` | Ограничение нагрузки |
| `--yes` | Подтвердить активное сканирование |

Полный список: `python scan.py --help`.

## Выходные файлы

```text
out/
  endpoints.json        нормализованный список
  nuclei_targets.txt    цели для nuclei
  ffuf_jobs.json        задания ffuf
  parsed_endpoints.csv  плоская таблица
  00_parse_report.md
  01_report_nuclei.md
  02_report_ffuf.md
  03_run_log.md
  ffuf/                 результаты ffuf
```

## WAF matrix

```powershell
Copy-Item .\examples\waf-scope.example.json .\waf-scope.json
# заполните scope, поставьте "authorized": true и свой policyUrl
.\waf-matrix.ps1 -ScopeFile .\waf-scope.json -Authorized
```

Без `-Authorized`, `"authorized": true` и заполненного `policyUrl` скрипт работает как dry-run.

## Ограничения

- `nuclei` и `ffuf` должны быть установлены отдельно.
- WAF может блокировать запросы; результаты зависят отRate limiting и поведения цели.
- Инструмент не обходит аутентификацию и не эксплуатирует уязвимости.
- Отчёты могут содержать чувствительные URL; не публикуйте их без проверки.

## Безопасность

Используйте ReconFlow только на системах, для которых есть письменное разрешение. Активные стадии требуют `--yes`; для ограничения скоупа используйте `--allow-hosts`. Подробнее — в [SECURITY.md](SECURITY.md).

## Лицензия

MIT. См. [LICENSE](LICENSE).
