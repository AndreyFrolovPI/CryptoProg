#include <cryptopp/files.h>
#include <cryptopp/hex.h>
#include <cryptopp/sha.h>
#include <iostream>
#include <string>

int main(int argc, char* argv[])
{
    if (argc != 2 || std::string(argv[1]) == "--help") {
        std::cout << "Использование: ./hash <файл>\n";
        return argc == 1 || argc == 2 ? 0 : 1;
    }

    try {
        CryptoPP::SHA256 sha;
        std::string result;

        
        CryptoPP::FileSource input(argv[1], true,
            new CryptoPP::HashFilter(sha,
                new CryptoPP::HexEncoder(new CryptoPP::StringSink(result), false)));

        std::cout << result << '\n';
    } catch (const std::exception& e) {
        std::cerr << "Ошибка: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
