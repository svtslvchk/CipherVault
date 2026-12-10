# CipherVault

Курсовая работа по дисциплине «Основы криптографии».

CipherVault предназначен для обучения и не рассчитан на промышленную защиту конфиденциальных данных.

**Вариант:** 19.

## О проекте

CipherVault — клиент-серверное приложение с использованием самостоятельно реализованных криптографических алгоритмов.

## Технологический стек

- C#
- .NET 10
- ASP.NET Core Web API
- Entity Framework Core
- SQLite
- xUnit
- Git

## Структура решения

- `CipherVault.Cryptography` — криптографическая библиотека.
- `CipherVault.Contracts` — общие контракты.
- `CipherVault.Server` — серверное приложение.
- `CipherVault.Client` — клиентское приложение.
- `CipherVault.Tests` — тестирование.

## Криптографические алгоритмы

- RC6
- MacGuffin

## Сборка проекта

```bash
dotnet restore
dotnet build
```

## Запуск тестов

```bash
dotnet test
```

## Запуск сервера и база данных

Перед запуском задайте `Jwt__SecretKey` в окружении сервера. Сервис ожидает Base64 от не менее чем 32 случайных байт. Для локального запуска в Bash сгенерируйте ключ в том же терминале.

```bash
export Jwt__SecretKey="$(openssl rand -base64 32)"
```

Сохраняйте один и тот же ключ для запусков, между которыми должны действовать уже выданные токены. Храните его вне репозитория. По умолчанию токены HS256 действуют 60 минут, издатель — `CipherVault`, получатель — `CipherVault.Client`.

Из корня репозитория восстановите локальный инструмент EF Core, примените миграции и запустите сервер.

```bash
dotnet tool restore
dotnet ef database update --project src/CipherVault.Server --startup-project src/CipherVault.Server
dotnet run --project src/CipherVault.Server --launch-profile http
```

Профиль `http` открывает `GET http://localhost:5015/api/health`. В Development документ OpenAPI доступен по адресу `http://localhost:5015/openapi/v1.json`.

Параметры находятся в `src/CipherVault.Server/appsettings.json`. Относительные пути вычисляются от `ContentRootPath` сервера. При запуске из исходников это каталог `src/CipherVault.Server`.

| Параметр | Значение по умолчанию | Переменная окружения |
|---|---|---|
| `ConnectionStrings:DefaultConnection` | `Data Source=data/ciphervault.db` | `ConnectionStrings__DefaultConnection` |
| `FileStorage:RootPath` | `data/storage/` | `FileStorage__RootPath` |
| `FileStorage:MaxUploadBytes` | `104857600` (100 MiB) | `FileStorage__MaxUploadBytes` |

В Bash переопределение можно задать перед применением миграций и запуском.

```bash
export ConnectionStrings__DefaultConnection='Data Source=data/dev.db'
export FileStorage__RootPath='data/dev-storage'
```

В PowerShell для тех же значений используйте `$env:ConnectionStrings__DefaultConnection` и `$env:FileStorage__RootPath`. Сервер включает проверку внешних ключей для соединений SQLite. Миграции применяются командой `dotnet ef database update`. Каталог хранилища создаётся при первом сохранении и должен находиться вне `wwwroot`. Сервис хранит переданные байты под собственным `StorageKey`, а виртуальный путь используется в метаданных.

## Проверка аутентификации через API

1. Отправьте `POST /api/auth/register` с JSON-полями `username` и `password`. При успешной регистрации сервер вернёт `201 Created`.
2. Отправьте те же данные на `POST /api/auth/login` и возьмите `accessToken` из ответа `200 OK`.
3. Отправьте `GET /api/auth/me` с заголовком `Authorization: Bearer <accessToken>`. В ответе `200 OK` будут поля `id`, `username` и `createdAt`. Без действительного токена или если учётная запись удалена, сервер вернёт `401 Unauthorized`.

Пример для локального профиля `http` в Bash с `curl` и `jq`.

```bash
api=http://localhost:5015/api/auth
credentials='{"username":"demo-user","password":"local-demo-password"}'
curl --fail-with-body --json "$credentials" "$api/register"
access_token=$(curl --fail-with-body --silent --show-error --json "$credentials" "$api/login" | jq -er '.accessToken')
curl --fail-with-body -H "Authorization: Bearer $access_token" "$api/me"
```

Документ OpenAPI в режиме Development описывает схему Bearer для `GET /api/auth/me`. В клиенте OpenAPI с поддержкой аутентификации выберите Bearer и вставьте значение `accessToken`.

## Файловый API

Все операции требуют заголовок `Authorization: Bearer <accessToken>`. Сервер берёт идентификатор владельца из `sub` проверенного JWT. Список фильтруется по владельцу, а скачивание и удаление ищут запись по паре из идентификатора файла и идентификатора владельца. Идентификатор пользователя в запросе не меняет владельца.

| Операция | Запрос | Успешный ответ | Возможные ошибки |
|---|---|---|---|
| Список | `GET /api/files` | `200`, JSON-массив метаданных от новых к старым, включая `[]` | `401`, `500` |
| Загрузка | `POST /api/files` с одним полем `file` в `multipart/form-data` | `201`, JSON с метаданными и заголовок `Location` | `400`, `401`, `413`, `500` |
| Скачивание | `GET /api/files/{id}` | `200`, исходные байты, `application/octet-stream` и имя в `Content-Disposition` | `401`, `404`, `500` |
| Удаление | `DELETE /api/files/{id}` | `204` без тела | `401`, `404`, `500` |

Метаданные содержат `id`, `name`, `sizeBytes` и `uploadedAtUtc` в UTC. Для отсутствующего и чужого файла API возвращает одинаковый `404`. Ошибки API используют формат `application/problem+json`. Ответ `401` также содержит `WWW-Authenticate: Bearer`.

Максимальный размер файла задаётся в байтах через `FileStorage:MaxUploadBytes` или `FileStorage__MaxUploadBytes`. По умолчанию это 100 MiB, а для служебных данных multipart в лимите запроса предусмотрено ещё 64 KiB. Файлы хранятся вне `wwwroot` в каталоге `FileStorage:RootPath`. Физическое имя формируется из сгенерированного сервером UUID. Сервис проверяет границы каталога и отклоняет символические ссылки в рабочих путях хранилища. Запись в каталог хранилища и изменение его родительских директорий должны быть доступны только доверенным учётным записям ОС.

Загрузка сохраняет переданные клиентом байты без преобразования. Для файлов с одинаковым отображаемым именем сервер выдаёт разные идентификаторы.

### Загрузка зашифрованного файла

Передайте уже зашифрованный файл в поле `file`. Подставьте токен, полученный при входе.

```bash
curl --fail-with-body -H "Authorization: Bearer $access_token" \
  -F 'file=@./report.cv' http://localhost:5015/api/files
```

Адрес для скачивания нового файла указан в заголовке `Location` ответа на загрузку. `GET /api/files` с тем же токеном включает новый файл в список.

Для скачивания отправьте `GET` по адресу из `Location` с токеном владельца.

```bash
curl --fail-with-body -H "Authorization: Bearer $access_token" \
  -o downloaded.cv 'http://localhost:5015/api/files/<id>'
```

Чтобы удалить файл и его метаданные, отправьте `DELETE` по тому же адресу с токеном владельца. При успешном удалении сервер вернёт `204 No Content`.

### Согласованность SQLite и файлового хранилища

При ошибке загрузки сервис очищает частичный файл, а при отказе SQLite удаляет уже записанный файл. Во время удаления сервис перемещает файл в `.pending-deletion`, удаляет метаданные и затем очищает временный файл. Если SQLite отклоняет удаление метаданных, сервис восстанавливает файл на прежнем месте. Отсутствие физического файла при удалении метаданных и сбои очистки регистрируются в журнале.

Компенсация выполняется в работающем процессе. После аварийной остановки могут остаться временные файлы, сохранённый файл без записи SQLite или запись, файл которой остался в `.pending-deletion`. Автоматического восстановления таких состояний при запуске пока нет.

## Конфигурация клиента

Клиент по умолчанию использует `http://localhost:5015/` и тайм-аут 120 секунд на каждый HTTP-запрос, включая передачу тела. Адрес и тайм-аут можно переопределить в окружении.

```bash
export CIPHERVAULT_SERVER_URL='http://localhost:5015/'
export CIPHERVAULT_HTTP_TIMEOUT_SECONDS=120
```

`CipherVaultClient` используется на протяжении клиентской сессии. `Auth.LoginAsync` получает профиль, `Session.SignOut()` завершает сессию, а `Files` предоставляет операции с зашифрованными файлами. При загрузке и скачивании клиент оставляет переданные потоки открытыми.

После запуска сервера откройте клиент в отдельном интерактивном терминале.

```bash
dotnet run --project src/CipherVault.Client
```

Выберите регистрацию или вход. Пароль вводится без отображения символов. После входа появится меню файлов, а пункт `5` завершит сессию и вернёт меню входа.

Пункт `2` загружает локальный файл. Введите путь, выберите RC6 или MacGuffin и подтвердите отдельный пароль шифрования. Клиент отправляет контейнер после локального шифрования и показывает выданный сервером ID. Лимит сервера применяется к размеру контейнера. Во время шифрования и загрузки операцию можно отменить через `Ctrl+C`.

## Документация

- `docs/theory` — математическая теория.
- `docs/architecture` — архитектура проекта.
- `docs/tasks` — технические задания.
- `docs/report` — материалы пояснительной записки.
- [Формат зашифрованного файла и файловый сервис](docs/architecture/encrypted-file-format.md).
- [Схема базы данных SQLite](docs/architecture/sqlite-schema.md).
