#pragma once
#include <vector>
#include <cstdint>
#include <string>
#include <iostream>

struct ResPQ {
    std::vector<uint8_t> nonce;
    std::vector<uint8_t> server_nonce;
    std::vector<uint8_t> pq;
    std::vector<uint64_t> fingerprints;

    friend std::ostream& operator<<(std::ostream& os, const ResPQ& obj);
};

struct ServerDHParamsOk {
    std::vector<uint8_t> nonce;
    std::vector<uint8_t> server_nonce;
    std::vector<uint8_t> encrypted_answer;

    friend std::ostream& operator<<(std::ostream& os, const ServerDHParamsOk& obj);
};

class MTProtoParser {
public:
    static ResPQ parseResPQ(const std::vector<uint8_t>& data);
    static ServerDHParamsOk parseServerDHParams(const std::vector<uint8_t>& data);
};