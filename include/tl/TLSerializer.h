#pragma once
#include <vector>
#include <cstdint>
#include <string>

class TLSerializer {
private:
    std::vector<uint8_t> buffer;

public:
    void writeInt32(uint32_t value);
    void writeInt64(uint64_t value);
    void writeDouble(double value);
    void writeBytes(const std::vector<uint8_t>& data);
    void writeString(const std::string& str);
    void writeBool(bool value);
    std::vector<uint8_t> getBuffer() const;
};