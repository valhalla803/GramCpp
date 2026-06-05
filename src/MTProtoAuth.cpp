#include "../include/MTProtoAuth.h"
#include "../include/Crypto.h"
#include <ctime>
#include <cstdlib>
#include <cstring>

void MTProtoAuth::writeInt32(std::vector<uint8_t>& buffer, uint32_t value) {
    buffer.push_back(value & 0xFF);
    buffer.push_back((value >> 8) & 0xFF);
    buffer.push_back((value >> 16) & 0xFF);
    buffer.push_back((value >> 24) & 0xFF);
}

void MTProtoAuth::writeInt64(std::vector<uint8_t>& buffer, uint64_t value) {
    writeInt32(buffer, value & 0xFFFFFFFF);
    writeInt32(buffer, value >> 32);
}

void MTProtoAuth::writeBytes(std::vector<uint8_t>& buffer, const std::vector<uint8_t>& data) {
    buffer.insert(buffer.end(), data.begin(), data.end());
}

void MTProtoAuth::writeTLString(std::vector<uint8_t>& buffer, const std::vector<uint8_t>& data) {
    uint32_t len = data.size();
    if (len <= 253) {
        buffer.push_back(len);
        writeBytes(buffer, data);
        int padding = (1 + len) % 4;
        if (padding > 0) {
            for (int i = 0; i < 4 - padding; i++) buffer.push_back(0);
        }
    } else {
        buffer.push_back(254);
        buffer.push_back(len & 0xFF);
        buffer.push_back((len >> 8) & 0xFF);
        buffer.push_back((len >> 16) & 0xFF);
        writeBytes(buffer, data);
        int padding = (4 + len) % 4;
        if (padding > 0) {
            for (int i = 0; i < 4 - padding; i++) buffer.push_back(0);
        }
    }
}

std::vector<uint8_t> MTProtoAuth::buildReqPqMultiPayload() {
    std::vector<uint8_t> payload;
    writeInt64(payload, 0);
    uint64_t unix_time = time(nullptr);
    uint64_t message_id = (unix_time << 32);
    writeInt64(payload, message_id);
    writeInt32(payload, 20);
    writeInt32(payload, 0xbe7e8ef1);
    
    std::vector<uint8_t> nonce = Crypto::generateRandomBytes(16);
    writeBytes(payload, nonce);
    return payload;
}

std::vector<uint8_t> MTProtoAuth::buildReqDHParams(
    const std::vector<uint8_t>& nonce,
    const std::vector<uint8_t>& server_nonce,
    const std::vector<uint8_t>& p,
    const std::vector<uint8_t>& q,
    const std::vector<uint8_t>& pq,
    uint64_t fingerprint,
    const std::string& publicKeyPem) {

    std::vector<uint8_t> new_nonce = Crypto::generateRandomBytes(32);

    std::vector<uint8_t> inner_data;
    writeInt32(inner_data, 0x83c95aec);
    writeTLString(inner_data, pq);
    writeTLString(inner_data, p);
    writeTLString(inner_data, q);
    writeBytes(inner_data, nonce);
    writeBytes(inner_data, server_nonce);
    writeBytes(inner_data, new_nonce);

    std::vector<uint8_t> hash = Crypto::sha1(inner_data);
    
    std::vector<uint8_t> data_with_hash;
    writeBytes(data_with_hash, hash);
    writeBytes(data_with_hash, inner_data);
    
    while (data_with_hash.size() < 255) {
        data_with_hash.push_back(rand() % 256);
    }

    std::vector<uint8_t> encrypted_data = Crypto::rsaEncrypt(data_with_hash, publicKeyPem);

    std::vector<uint8_t> message_data;
    writeInt32(message_data, 0xd712e4be);
    writeBytes(message_data, nonce);
    writeBytes(message_data, server_nonce);
    writeTLString(message_data, p);
    writeTLString(message_data, q);
    writeInt64(message_data, fingerprint);
    writeTLString(message_data, encrypted_data);

    std::vector<uint8_t> payload;
    writeInt64(payload, 0);
    uint64_t unix_time = time(nullptr);
    writeInt64(payload, (unix_time << 32));
    writeInt32(payload, message_data.size());
    writeBytes(payload, message_data);

    return payload;
}