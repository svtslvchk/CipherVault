using System.Net;
using System.Security.Cryptography;

namespace CipherVault.Client;

internal static class ConsoleErrors
{
    internal static string? Describe(Exception exception) => exception switch
    {
        CipherVaultApiException api => DescribeApiError(api),
        TimeoutException => "Сервер не ответил вовремя. Повторите попытку.",
        OperationCanceledException => "Операция отменена.",
        CryptographicException => "Неверный пароль или файл повреждён.",
        InvalidDataException => "Контейнер повреждён либо использует неподдерживаемый формат или алгоритм.",
        IOException or UnauthorizedAccessException => "Ошибка файловой системы. Проверьте путь, права доступа и свободное место.",
        ArgumentException or NotSupportedException => "Некорректный путь или параметры операции.",
        _ => null
    };

    private static string DescribeApiError(CipherVaultApiException exception) => exception.StatusCode switch
    {
        HttpStatusCode.BadRequest => "Сервер отклонил запрос. Проверьте введённые данные.",
        HttpStatusCode.Unauthorized => "Требуется вход в аккаунт.",
        HttpStatusCode.Forbidden => "Сервер отказал в доступе.",
        HttpStatusCode.NotFound => "Файл не найден или недоступен.",
        HttpStatusCode.Conflict => "Операция конфликтует с текущим состоянием данных.",
        HttpStatusCode.RequestEntityTooLarge => "Зашифрованный файл превышает лимит загрузки сервера.",
        null when exception.InnerException is HttpRequestException or HttpIOException => "Не удалось связаться с сервером.",
        null => "Сервер вернул некорректный ответ.",
        HttpStatusCode code when (int)code is >= 500 and < 600 => "Ошибка на сервере. Повторите попытку позже.",
        HttpStatusCode code => $"Сервер вернул ошибку HTTP {(int)code}."
    };
}
