#pragma once
#include <vector>
#include <cstdint>
#include <string>

class Crypto {
public:
    static std::vector<uint8_t> generateRandomBytes(int length);
    static std::vector<uint8_t> sha1(const std::vector<uint8_t>& data);
    static std::vector<uint8_t> rsaEncrypt(const std::vector<uint8_t>& data, const std::string& publicKeyPem);
    
    static std::vector<uint8_t> aesIgeDecrypt(const std::vector<uint8_t>& ciphertext, const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv);
    static std::vector<uint8_t> aesIgeEncrypt(const std::vector<uint8_t>& plaintext, const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv);
    
    static std::vector<uint8_t> modExp(const std::vector<uint8_t>& base, const std::vector<uint8_t>& exp, const std::vector<uint8_t>& mod);
};