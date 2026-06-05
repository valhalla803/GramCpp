#pragma once
#include <vector>
#include <cstdint>
#include <string>

class Crypto {
public:
    static std::vector<uint8_t> generateRandomBytes(int length);
    static std::vector<uint8_t> sha1(const std::vector<uint8_t>& data);
    static std::vector<uint8_t> rsaEncrypt(const std::vector<uint8_t>& data, const std::string& publicKeyPem);
};