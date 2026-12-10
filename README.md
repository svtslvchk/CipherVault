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

## Загрузка зашифрованного файла

Передайте уже зашифрованный файл в поле `file`. Подставьте токен, полученный при входе.

```bash
curl --fail-with-body -H "Authorization: Bearer $access_token" \
  -F 'file=@./report.cv' http://localhost:5015/api/files
```

При успешной загрузке сервер возвращает `201 Created`, метаданные файла и ссылку для скачивания в заголовке `Location`. `GET /api/files` с тем же токеном включает новый файл в список. Для файлов с одинаковым отображаемым именем сервер выдаёт разные идентификаторы.

Для скачивания отправьте `GET` по адресу из `Location` с токеном владельца.

```bash
curl --fail-with-body -H "Authorization: Bearer $access_token" \
  -o downloaded.cv 'http://localhost:5015/api/files/<id>'
```

Чтобы удалить файл и его метаданные, отправьте `DELETE` по тому же адресу с токеном владельца. При успешном удалении сервер вернёт `204 No Content`.

## Документация

- `docs/theory` — математическая теория.
- `docs/architecture` — архитектура проекта.
- `docs/tasks` — технические задания.
- `docs/report` — материалы пояснительной записки.
- [Формат зашифрованного файла и файловый сервис](docs/architecture/encrypted-file-format.md).
- [Схема базы данных SQLite](docs/architecture/sqlite-schema.md).
