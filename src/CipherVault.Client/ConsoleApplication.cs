using System.Net;
using CipherVault.Contracts.Authentication;

namespace CipherVault.Client;

internal sealed class ConsoleApplication(AuthApiClient auth, UserSession session,
    ConsoleFileList fileList, ConsoleFileUpload fileUpload, ConsoleFileDownload fileDownload)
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
                Console.WriteLine("Сессия истекла или была отклонена. Войдите снова.");
            }

            fileMenuWasShown = user is not null;
            ShowMenu(user);
            string? choice = Console.ReadLine()?.Trim();
            if (choice is null or "0")
            {
                return;
            }

            if (user is not null && !session.IsAuthenticated)
            {
                continue;
            }

            try
            {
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
                }
                else if (choice == "5")
                {
                    session.SignOut();
                    fileMenuWasShown = false;
                    Console.WriteLine("Вы вышли из аккаунта.");
                }
                else
                {
                    await RunFileActionAsync(choice);
                }
            }
            catch (CipherVaultApiException exception) when (user is not null && exception.StatusCode == HttpStatusCode.Unauthorized)
            {
                session.SignOut();
            }
            catch (Exception exception)
            {
                if (ConsoleErrors.Describe(exception) is not string message)
                {
                    throw;
                }

                Console.WriteLine(message);
            }
        }
    }

    private async Task RunFileActionAsync(string choice)
    {
        switch (choice)
        {
            case "1":
                await fileList.ShowAsync();
                break;
            case "2":
                await fileUpload.RunAsync();
                break;
            case "3":
                if (await fileList.SelectAsync() is { } file)
                {
                    await fileDownload.RunAsync(file.Id);
                }

                break;
            case "4":
                await fileList.DeleteAsync();
                break;
            default:
                Console.WriteLine("Выберите пункт меню по номеру.");
                break;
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
            Console.WriteLine($"Файлы пользователя {ConsoleText.Safe(user.Username)}");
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
                Console.WriteLine($"Пользователь {ConsoleText.Safe(response.Username)} зарегистрирован. Теперь можно войти.");
            }
            else
            {
                await auth.LoginAsync(new LoginRequest { Username = username, Password = password });
                Console.WriteLine("Вход выполнен.");
            }
        }
        catch (CipherVaultApiException exception) when (register && exception.StatusCode == HttpStatusCode.Conflict)
        {
            Console.WriteLine("Это имя пользователя уже занято.");
        }
        catch (CipherVaultApiException exception) when (!register && exception.StatusCode == HttpStatusCode.Unauthorized)
        {
            Console.WriteLine("Неверное имя пользователя или пароль.");
        }
    }
}
