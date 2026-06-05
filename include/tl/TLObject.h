#pragma once
#include <vector>
#include <cstdint>

class TLObject {
public:
    virtual ~TLObject() = default;
    virtual std::vector<uint8_t> serialize() const = 0;
};