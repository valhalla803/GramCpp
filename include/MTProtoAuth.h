#pragma once
#include <vector>
#include <cstdint>
#include <string>

class MTProtoAuth {
private:
    static void writeInt32(std::vector<uint8_t>& buffer, uint32_t value);
    static void writeInt64(std::vector<uint8_t>& buffer, uint64_t value);
    static void writeBytes(std::vector<uint8_t>& buffer, const std::vector<uint8_t>& data);
    static void writeTLString(std::vector<uint8_t>& buffer, const std::vector<uint8_t>& data);

public:
    static std::vector<uint8_t> buildReqPqMultiPayload();
    static std::vector<uint8_t> buildReqDHParams(
        const std::vector<uint8_t>& nonce,
        const std::vector<uint8_t>& server_nonce,
        const std::vector<uint8_t>& p,
        const std::vector<uint8_t>& q,
        const std::vector<uint8_t>& pq,
        uint64_t fingerprint,
        const std::string& publicKeyPem
    );
};