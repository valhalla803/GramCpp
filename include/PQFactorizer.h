#pragma once
#include <cstdint>
#include <string>

class PQFactorizer {
public:
    static bool factorize(const std::string& pq_hex, uint64_t& p, uint64_t& q);
    static uint64_t hexToUint64(const std::string& hex);

private:
    static uint64_t gcd(uint64_t a, uint64_t b);
    static uint64_t pollard_rho(uint64_t n);
};