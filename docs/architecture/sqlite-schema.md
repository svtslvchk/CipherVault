# Схема SQLite для CipherVault.Server

Схема состоит из двух таблиц. `Users` хранит имя пользователя, хеш пароля и время создания. `StoredFiles` хранит владельца, виртуальный путь, внутренний ключ хранилища, размер зашифрованного файла в байтах и время создания и изменения записи. Файлы хранятся отдельно, а криптографические метаданные остаются в [формате зашифрованного файла](encrypted-file-format.md).

## Целевая схема для этапа 5.3

`Guid`, `string` и `DateTime` отображаются в `TEXT`, а `long` — в `INTEGER`. [Типы Microsoft.Data.Sqlite](https://learn.microsoft.com/dotnet/standard/data/sqlite/types)

```sql
CREATE TABLE Users (
    Id TEXT NOT NULL PRIMARY KEY,
    Username TEXT NOT NULL UNIQUE,
    PasswordHash TEXT NOT NULL,
    CreatedAtUtc TEXT NOT NULL
);

CREATE TABLE StoredFiles (
    Id TEXT NOT NULL PRIMARY KEY,
    UserId TEXT NOT NULL,
    VirtualPath TEXT NOT NULL,
    StorageKey TEXT NOT NULL UNIQUE,
    SizeBytes INTEGER NOT NULL,
    CreatedAtUtc TEXT NOT NULL,
    UpdatedAtUtc TEXT NOT NULL,
    CONSTRAINT FK_StoredFiles_Users_UserId
        FOREIGN KEY (UserId) REFERENCES Users (Id) ON DELETE RESTRICT,
    CONSTRAINT UQ_StoredFiles_UserId_VirtualPath
        UNIQUE (UserId, VirtualPath),
    CONSTRAINT CK_StoredFiles_SizeBytes
        CHECK (typeof(SizeBytes) = 'integer' AND SizeBytes >= 0),
    CONSTRAINT CK_StoredFiles_VirtualPath
        CHECK (substr(VirtualPath, 1, 1) = '/' AND instr(VirtualPath, char(92)) = 0)
);
```

- **Владелец.** `User.Files` содержит файлы пользователя, а `StoredFile.User` указывает на обязательного владельца. Проверка внешних ключей включается для соединений SQLite при интеграции. `ON DELETE RESTRICT` запрещает удаление владельца с файлами, чтобы удаление можно было согласовать с физическим хранилищем. [Внешние ключи SQLite](https://sqlite.org/foreignkeys.html)
- **Уникальность.** Имя пользователя и ключ хранилища уникальны во всей базе. Один виртуальный путь может принадлежать разным пользователям, но у каждого пользователя встречается единожды. Сравнение строк использует стандартную чувствительность SQLite к регистру.
- **Виртуальный путь.** Начальный `/` обозначает корень хранилища пользователя. Все разделители — прямые косые черты, например `/documents/report.pdf`. `StorageKey` — непрозрачный идентификатор, по которому сервер находит файл в физическом хранилище.
- **Время.** Все поля с суффиксом `Utc` хранят значения в UTC. При настройке EF Core в этапе 5.3 запись должна принимать значения UTC, а при чтении модель должна получать `DateTimeKind.Utc`.

На этапе 5.2 определены модели и схема. Настройка EF Core, создание таблиц и проверка ограничений SQLite относятся к этапу 5.3.
