#include "../include/MTProtoParser.h"
#include <iomanip>

static std::string toHex(const std::vector<uint8_t>& vec) {
    std::string res;
    char buf[3];
    for (uint8_t b : vec) {
        snprintf(buf, sizeof(buf), "%02x", b);
        res += buf;
    }
    return res;
}

std::ostream& operator<<(std::ostream& os, const ResPQ& obj) {
    os << "{\n"
       << "  \"_\" : \"resPQ\",\n"
       << "  \"nonce\" : \"" << toHex(obj.nonce) << "\",\n"
       << "  \"server_nonce\" : \"" << toHex(obj.server_nonce) << "\",\n"
       << "  \"pq\" : \"" << toHex(obj.pq) << "\",\n"
       << "  \"server_public_key_fingerprints\" : [\n";
    for (size_t i = 0; i < obj.fingerprints.size(); ++i) {
        char buf[20];
        snprintf(buf, sizeof(buf), "%016llx", (unsigned long long)obj.fingerprints[i]);
        os << "    \"" << buf << "\"";
        if (i < obj.fingerprints.size() - 1) os << ",";
        os << "\n";
    }
    os << "  ]\n"
       << "}";
    return os;
}

std::ostream& operator<<(std::ostream& os, const ServerDHParamsOk& obj) {
    os << "{\n"
       << "  \"_\" : \"server_DH_params_ok\",\n"
       << "  \"nonce\" : \"" << toHex(obj.nonce) << "\",\n"
       << "  \"server_nonce\" : \"" << toHex(obj.server_nonce) << "\",\n"
       << "  \"encrypted_answer_length\" : " << obj.encrypted_answer.size() << ",\n"
       << "  \"encrypted_answer_hex\" : \"" << toHex(obj.encrypted_answer) << "\"\n"
       << "}";
    return os;
}

ResPQ MTProtoParser::parseResPQ(const std::vector<uint8_t>& data) {
    ResPQ result;
    if (data.size() < 70) return result;

    int offset = 25;
    result.nonce = std::vector<uint8_t>(data.begin() + offset, data.begin() + offset + 16);
    offset += 16;

    result.server_nonce = std::vector<uint8_t>(data.begin() + offset, data.begin() + offset + 16);
    offset += 16;

    uint8_t pq_len = data[offset];
    offset += 1;
    result.pq = std::vector<uint8_t>(data.begin() + offset, data.begin() + offset + pq_len);
    offset += pq_len;

    int padding = (1 + pq_len) % 4;
    if (padding > 0) offset += (4 - padding);

    offset += 4;
    uint32_t count = data[offset] | (data[offset+1] << 8) | (data[offset+2] << 16) | (data[offset+3] << 24);
    offset += 4;

    for (uint32_t i = 0; i < count; ++i) {
        uint64_t fp = 0;
        for (int j = 0; j < 8; ++j) {
            fp |= (static_cast<uint64_t>(data[offset + j]) << (j * 8));
        }
        result.fingerprints.push_back(fp);
        offset += 8;
    }

    return result;
}

ServerDHParamsOk MTProtoParser::parseServerDHParams(const std::vector<uint8_t>& data) {
    ServerDHParamsOk result;
    int offset = -1;

    for (size_t i = 0; i < data.size() - 4; ++i) {
        if (data[i] == 0x5c && data[i+1] == 0x07 && data[i+2] == 0xe8 && data[i+3] == 0xd0) {
            offset = i + 4;
            break;
        }
    }

    if (offset == -1 || offset + 32 > data.size()) return result;

    result.nonce = std::vector<uint8_t>(data.begin() + offset, data.begin() + offset + 16);
    offset += 16;
    
    result.server_nonce = std::vector<uint8_t>(data.begin() + offset, data.begin() + offset + 16);
    offset += 16;

    if (offset < data.size()) {
        uint32_t len = data[offset];
        if (len <= 253) {
            offset += 1;
            if (offset + len <= data.size()) {
                result.encrypted_answer = std::vector<uint8_t>(data.begin() + offset, data.begin() + offset + len);
            }
        } else if (len == 254) {
            if (offset + 3 < data.size()) {
                uint32_t ext_len = data[offset+1] | (data[offset+2] << 8) | (data[offset+3] << 16);
                offset += 4;
                if (offset + ext_len <= data.size()) {
                    result.encrypted_answer = std::vector<uint8_t>(data.begin() + offset, data.begin() + offset + ext_len);
                }
            }
        }
    }

    return result;
}