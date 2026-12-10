using System.Net;
using CipherVault.Contracts.Authentication;

namespace CipherVault.Client;

internal sealed class ConsoleApplication(AuthApiClient auth, UserSession session,
    ConsoleFileUpload fileUpload, ConsoleFileDownload fileDownload)
{
    private const int MinimumUsernameLength = 3;
    private const int MaximumUsernameLength = 50;
    private const int MinimumPasswordLength = 15;

    internal async Task RunAsync()
    {
        bool fileMenuWasShown = false;
        while (true)
        {
            CurrentUserResponse? user = session.CurrentUser;
            if (fileMenuWasShown && user is null)
            {
                Console.WriteLine("Срок действия сессии истёк. Войдите снова.");
            }

            fileMenuWasShown = user is not null;
            ShowMenu(user);
            string? choice = Console.ReadLine()?.Trim();
            if (choice is null or "0")
            {
                return;
            }

            if (user is null)
            {
                if (choice is "1" or "2")
                {
                    await AuthenticateAsync(register: choice == "1");
                }
                else
                {
                    Console.WriteLine("Выберите пункт меню по номеру.");
                }

                continue;
            }

            if (!session.IsAuthenticated)
            {
                continue;
            }

            switch (choice)
            {
                case "2":
                    await fileUpload.RunAsync();
                    break;
                case "3":
                    await fileDownload.RunAsync();
                    break;
                case "1" or "4":
                    Console.WriteLine("Файловая операция будет доступна на следующем этапе.");
                    break;
                case "5":
                    session.SignOut();
                    fileMenuWasShown = false;
                    Console.WriteLine("Вы вышли из аккаунта.");
                    break;
                default:
                    Console.WriteLine("Выберите пункт меню по номеру.");
                    break;
            }
        }
    }

    private static void ShowMenu(CurrentUserResponse? user)
    {
        Console.WriteLine();
        if (user is null)
        {
            Console.WriteLine("CipherVault");
            Console.WriteLine("1. Регистрация");
            Console.WriteLine("2. Вход");
        }
        else
        {
            Console.WriteLine($"Файлы пользователя {DisplayName(user.Username)}");
            Console.WriteLine("1. Просмотреть список файлов");
            Console.WriteLine("2. Загрузить файл");
            Console.WriteLine("3. Скачать файл");
            Console.WriteLine("4. Удалить файл");
            Console.WriteLine("5. Выйти из аккаунта");
        }

        Console.WriteLine("0. Завершить работу");
        Console.Write("Выбор: ");
    }

    private async Task AuthenticateAsync(bool register)
    {
        Console.Write("Имя пользователя: ");
        string? input = Console.ReadLine();
        if (input is null)
        {
            return;
        }

        string username;
        try
        {
            username = input.Trim().Normalize();
        }
        catch (ArgumentException)
        {
            Console.WriteLine("Имя пользователя содержит некорректные символы.");
            return;
        }

        if (username.Length is < MinimumUsernameLength or > MaximumUsernameLength)
        {
            Console.WriteLine($"Имя пользователя должно содержать от {MinimumUsernameLength} до {MaximumUsernameLength} символов.");
            return;
        }

        string? password = PasswordInput.Read("Пароль: ");
        if (password is null)
        {
            return;
        }

        if (password.Length < MinimumPasswordLength)
        {
            Console.WriteLine($"Пароль должен содержать от {MinimumPasswordLength} до {PasswordInput.MaximumLength} символов.");
            return;
        }

        if (register)
        {
            string? confirmation = PasswordInput.Read("Повторите пароль: ");
            if (confirmation is null)
            {
                return;
            }

            if (!string.Equals(password, confirmation, StringComparison.Ordinal))
            {
                Console.WriteLine("Пароли не совпадают.");
                return;
            }
        }

        try
        {
            if (register)
            {
                RegisterResponse response = await auth.RegisterAsync(new RegisterRequest { Username = username, Password = password });
                Console.WriteLine($"Пользователь {DisplayName(response.Username)} зарегистрирован. Теперь можно войти.");
            }
            else
            {
                await auth.LoginAsync(new LoginRequest { Username = username, Password = password });
                Console.WriteLine("Вход выполнен.");
            }
        }
        catch (TimeoutException)
        {
            Console.WriteLine("Сервер не ответил вовремя. Повторите попытку.");
        }
        catch (CipherVaultApiException exception)
        {
            Console.WriteLine(exception.StatusCode switch
            {
                HttpStatusCode.Conflict when register => "Это имя пользователя уже занято.",
                HttpStatusCode.Unauthorized when !register => "Неверное имя пользователя или пароль.",
                HttpStatusCode.BadRequest => "Сервер отклонил введённые данные.",
                null when exception.InnerException is HttpRequestException or HttpIOException => "Не удалось связаться с сервером.",
                null => "Сервер вернул некорректный ответ.",
                _ => $"Сервер вернул ошибку HTTP {(int)exception.StatusCode.Value}."
            });
        }
    }

    private static string DisplayName(string username) =>
        string.Concat(username.Select(character => char.IsControl(character) ? '\uFFFD' : character));
}
