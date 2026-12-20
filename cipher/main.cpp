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

string readPassword()
{
    string password;
    if (isatty(STDIN_FILENO)) {
        char* line = getpass("Введите пароль: ");
        if (line != nullptr)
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

int main(int argc, char* argv[])
{
    string mode = argc > 1 ? argv[1] : "";
    if (argc != 4 || (mode != "enc" && mode != "dec")) {
        std::cout << "Использование: ./cipher enc|dec <входной файл> <новый файл>\n"
                  << "enc — зашифровать, dec — расшифровать.\n";
        return argc == 1 || mode == "--help" ? 0 : 1;
    }
    try {
        string data;
        CryptoPP::FileSource input(argv[2], true, new CryptoPP::StringSink(data));
        string password = readPassword();
        string result = mode == "enc" ? encryptFile(data, password)
                                      : decryptFile(data, password);
        saveFile(argv[3], result);
        std::cout << (mode == "enc" ? "Файл зашифрован: " : "Файл расшифрован: ")
                  << argv[3] << '\n';
    } catch (const std::exception& e) {
        std::cerr << "Ошибка: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
