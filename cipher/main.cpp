#include <cryptopp/aes.h>
#include <cryptopp/files.h>
#include <cryptopp/hmac.h>
#include <cryptopp/modes.h>
#include <cryptopp/osrng.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/sha.h>
#include <cstdio>
#include <iostream>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <sys/stat.h>

using CryptoPP::byte;
using CryptoPP::AES;
using CryptoPP::CBC_Mode;
using CryptoPP::SecByteBlock;
using std::string;

const size_t SALT_SIZE = 16;
const size_t IV_SIZE = AES::BLOCKSIZE;
const size_t KEY_SIZE = 32;
const size_t TAG_SIZE = CryptoPP::SHA256::DIGESTSIZE;
const unsigned int ITERATIONS = 220000;

string readPassword(bool encrypt)
{
    string password;
    if (isatty(STDIN_FILENO)) {
        const char* prompt = encrypt ? "Задайте пароль: " : "Введите пароль от файла: ";
        char* line = getpass(prompt);
        if (line == nullptr)
            throw std::runtime_error("Ошибка при вводе пароля.");
        password = line;
    } else {
        std::getline(std::cin, password);
    }
    if (password.empty())
        throw std::runtime_error("Пароль не должен быть пустым.");
    return password;
}


SecByteBlock deriveKeys(const string& password, const byte* salt)
{
    SecByteBlock keys(2 * KEY_SIZE);
    CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA512> pbkdf;
    pbkdf.DeriveKey(keys, keys.size(), 0,
                    reinterpret_cast<const byte*>(password.data()), password.size(),
                    salt, SALT_SIZE, ITERATIONS);
    return keys;
}

string encryptFile(const string& data, const string& password)
{
    CryptoPP::AutoSeededRandomPool random;
    byte salt[SALT_SIZE], iv[IV_SIZE];
    random.GenerateBlock(salt, SALT_SIZE);
    random.GenerateBlock(iv, IV_SIZE);
    SecByteBlock keys = deriveKeys(password, salt);


    string result(reinterpret_cast<const char*>(salt), SALT_SIZE);
    result.append(reinterpret_cast<const char*>(iv), IV_SIZE);
    CBC_Mode<AES>::Encryption aes;
    aes.SetKeyWithIV(keys, KEY_SIZE, iv);
    CryptoPP::StringSource source(data, true,
        new CryptoPP::StreamTransformationFilter(aes, new CryptoPP::StringSink(result)));

    CryptoPP::HMAC<CryptoPP::SHA256> hmac(keys + KEY_SIZE, KEY_SIZE);
    byte tag[TAG_SIZE];
    hmac.CalculateDigest(tag, reinterpret_cast<const byte*>(result.data()), result.size());
    result.append(reinterpret_cast<const char*>(tag), TAG_SIZE);
    return result;
}

string decryptFile(const string& data, const string& password)
{
    const size_t header = SALT_SIZE + IV_SIZE;
    if (data.size() < header + AES::BLOCKSIZE + TAG_SIZE ||
        (data.size() - header - TAG_SIZE) % AES::BLOCKSIZE != 0)
        throw std::runtime_error("Неверный формат зашифрованного файла.");

    const byte* start = reinterpret_cast<const byte*>(data.data());
    const byte* iv = start + SALT_SIZE;
    SecByteBlock keys = deriveKeys(password, start);


    size_t length = data.size() - TAG_SIZE;
    CryptoPP::HMAC<CryptoPP::SHA256> hmac(keys + KEY_SIZE, KEY_SIZE);
    if (!hmac.VerifyDigest(start + length, start, length))
        throw std::runtime_error("Неверный пароль или файл изменён.");

    string result;
    CBC_Mode<AES>::Decryption aes;
    aes.SetKeyWithIV(keys, KEY_SIZE, iv);
    CryptoPP::StringSource source(start + header, length - header, true,
        new CryptoPP::StreamTransformationFilter(aes, new CryptoPP::StringSink(result)));
    return result;
}

void saveFile(const char* path, const string& data)
{

    umask(0077); 
    std::FILE* output = std::fopen(path, "wbx");
    if (output == nullptr)
        throw std::runtime_error("Не удалось создать файл. Укажите новое имя и проверьте права.");
    size_t written = std::fwrite(data.data(), 1, data.size(), output);
    if (std::fclose(output) != 0 || written != data.size()) {
        std::remove(path);
        throw std::runtime_error("Ошибка записи файла.");
    }
}

void processFile(bool encrypt, const string& source, const string& target)
{
    struct stat info;
    if (stat(source.c_str(), &info) != 0 || !S_ISREG(info.st_mode)
        || access(source.c_str(), R_OK) != 0)
        throw std::runtime_error("Файл недоступен для чтения: " + source);
    if (target.empty())
        throw std::runtime_error("Укажите имя нового файла.");
    if (access(target.c_str(), F_OK) == 0)
        throw std::runtime_error("Файл уже существует: " + target);

    string data;
    CryptoPP::FileSource input(source.c_str(), true, new CryptoPP::StringSink(data));
    string password = readPassword(encrypt);
    string result = encrypt ? encryptFile(data, password) : decryptFile(data, password);
    saveFile(target.c_str(), result);
    std::cout << (encrypt ? "Зашифрованная копия создана: " : "Файл восстановлен: ")
              << target << '\n';
}

void runMenu()
{
    std::cout << "Шифрование\n"
              << "  1. Зашифровать\n"
              << "  2. Расшифровать\n";

    string mode, source, target;
    while (true) {
        std::cout << "Номер действия: ";
        if (!std::getline(std::cin, mode))
            throw std::runtime_error("Действие не выбрано.");
        if (mode == "1" || mode == "2")
            break;
        std::cerr << "Такого пункта нет. Введите 1 или 2.\n";
    }

    bool encrypt = (mode == "1");
    std::cout << (encrypt ? "Имя файла для шифрования: " : "Имя зашифрованного файла: ");
    if (!std::getline(std::cin, source) || source.empty())
        throw std::runtime_error("Укажите имя файла.");

    std::cout << (encrypt ? "Имя зашифрованной копии: " : "Имя восстановленного файла: ");
    if (!std::getline(std::cin, target))
        throw std::runtime_error("Не удалось прочитать имя файла.");

    processFile(encrypt, source, target);
}

int main()
{
    try {
        runMenu();
    } catch (const std::exception& e) {
        std::cerr << "Ошибка: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
