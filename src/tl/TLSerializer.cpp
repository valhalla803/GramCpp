#include "../../include/tl/TLSerializer.h"
#include <cstring>

void TLSerializer::writeInt32(uint32_t value) {
    buffer.push_back(value & 0xFF);
    buffer.push_back((value >> 8) & 0xFF);
    buffer.push_back((value >> 16) & 0xFF);
    buffer.push_back((value >> 24) & 0xFF);
}

void TLSerializer::writeInt64(uint64_t value) {
    writeInt32(value & 0xFFFFFFFF);
    writeInt32(value >> 32);
}

void TLSerializer::writeDouble(double value) {
    uint64_t raw;
    std::memcpy(&raw, &value, sizeof(double));
    writeInt64(raw);
}

void TLSerializer::writeBytes(const std::vector<uint8_t>& data) {
    uint32_t len = data.size();
    if (len <= 253) {
        buffer.push_back(len);
        buffer.insert(buffer.end(), data.begin(), data.end());
        int padding = (1 + len) % 4;
        if (padding > 0) {
            for (int i = 0; i < 4 - padding; i++) buffer.push_back(0);
        }
    } else {
        buffer.push_back(254);
        buffer.push_back(len & 0xFF);
        buffer.push_back((len >> 8) & 0xFF);
        buffer.push_back((len >> 16) & 0xFF);
        buffer.insert(buffer.end(), data.begin(), data.end());
        int padding = (4 + len) % 4;
        if (padding > 0) {
            for (int i = 0; i < 4 - padding; i++) buffer.push_back(0);
        }
    }
}

void TLSerializer::writeString(const std::string& str) {
    std::vector<uint8_t> data(str.begin(), str.end());
    writeBytes(data);
}

void TLSerializer::writeBool(bool value) {
    if (value) {
        writeInt32(0x997275b5);
    } else {
        writeInt32(0xbc799737);
    }
}

std::vector<uint8_t> TLSerializer::getBuffer() const {
    return buffer;
}