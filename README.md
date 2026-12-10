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

## Документация

- `docs/theory` — математическая теория.
- `docs/architecture` — архитектура проекта.
- `docs/tasks` — технические задания.
- `docs/report` — материалы пояснительной записки.
- [Формат зашифрованного файла и файловый сервис](docs/architecture/encrypted-file-format.md).
- [Схема базы данных SQLite](docs/architecture/sqlite-schema.md).
