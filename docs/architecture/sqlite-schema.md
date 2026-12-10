# Схема SQLite для CipherVault.Server

Схема состоит из двух таблиц. `Users` хранит имя пользователя, хеш пароля и время создания. `StoredFiles` хранит владельца, виртуальный путь, внутренний ключ хранилища, размер зашифрованного файла в байтах и время создания и изменения записи. Файлы хранятся отдельно, а криптографические метаданные остаются в [формате зашифрованного файла](encrypted-file-format.md).

## Схема миграции InitialCreate

`Guid`, `string` и `DateTime` отображаются в `TEXT`, а `long` — в `INTEGER`. [Типы Microsoft.Data.Sqlite](https://learn.microsoft.com/dotnet/standard/data/sqlite/types)

```sql
CREATE TABLE Users (
    Id TEXT NOT NULL PRIMARY KEY,
    Username TEXT NOT NULL,
    PasswordHash TEXT NOT NULL,
    CreatedAtUtc TEXT NOT NULL
);

CREATE TABLE StoredFiles (
    Id TEXT NOT NULL PRIMARY KEY,
    UserId TEXT NOT NULL,
    VirtualPath TEXT NOT NULL,
    StorageKey TEXT NOT NULL,
    SizeBytes INTEGER NOT NULL,
    CreatedAtUtc TEXT NOT NULL,
    UpdatedAtUtc TEXT NOT NULL,
    CONSTRAINT FK_StoredFiles_Users_UserId
        FOREIGN KEY (UserId) REFERENCES Users (Id) ON DELETE RESTRICT,
    CONSTRAINT CK_StoredFiles_SizeBytes
        CHECK (typeof(SizeBytes) = 'integer' AND SizeBytes >= 0),
    CONSTRAINT CK_StoredFiles_VirtualPath
        CHECK (substr(VirtualPath, 1, 1) = '/' AND instr(VirtualPath, char(92)) = 0)
);

CREATE UNIQUE INDEX IX_Users_Username ON Users (Username);
CREATE UNIQUE INDEX IX_StoredFiles_StorageKey ON StoredFiles (StorageKey);
CREATE UNIQUE INDEX IX_StoredFiles_UserId_VirtualPath ON StoredFiles (UserId, VirtualPath);
```

- **Владелец.** `User.Files` содержит файлы пользователя, а `StoredFile.User` указывает на обязательного владельца. Сервер включает проверку внешних ключей для соединений SQLite. `ON DELETE RESTRICT` запрещает удаление владельца с файлами, чтобы удаление можно было согласовать с физическим хранилищем. [Внешние ключи SQLite](https://sqlite.org/foreignkeys.html)
- **Уникальность.** Имя пользователя и ключ хранилища уникальны во всей базе. Один виртуальный путь может принадлежать разным пользователям, но у каждого пользователя встречается единожды. Сравнение строк использует стандартную чувствительность SQLite к регистру.
- **Виртуальный путь.** Начальный `/` обозначает корень хранилища пользователя. Все разделители — прямые косые черты, например `/documents/report.pdf`. `StorageKey` — непрозрачный идентификатор, по которому сервер находит файл в физическом хранилище.
- **Время.** Все поля с суффиксом `Utc` хранят значения в UTC. Преобразователь EF Core принимает значения с `DateTimeKind.Utc` и восстанавливает этот признак при чтении.

Миграция `InitialCreate` создаёт обе таблицы и ограничения. Команда применения приведена в [инструкции запуска](../../README.md#запуск-сервера-и-база-данных).
