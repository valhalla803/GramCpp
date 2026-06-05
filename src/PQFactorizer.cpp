#include "../include/PQFactorizer.h"
#include <cstdlib>
#include <algorithm>
#include <sstream>

uint64_t PQFactorizer::hexToUint64(const std::string& hex) {
    uint64_t val = 0;
    std::stringstream ss;
    ss << std::hex << hex;
    ss >> val;
    return val;
}

uint64_t PQFactorizer::gcd(uint64_t a, uint64_t b) {
    while (b) {
        a %= b;
        std::swap(a, b);
    }
    return a;
}

uint64_t PQFactorizer::pollard_rho(uint64_t n) {
    if (n % 2 == 0) return 2;
    uint64_t x = 2, y = 2, d = 1, c = 1;
    
    auto f = [&](uint64_t x, uint64_t n, uint64_t c) {
        return (uint64_t)(((__uint128_t)x * x + c) % n);
    };

    while (d == 1) {
        x = f(x, n, c);
        y = f(f(y, n, c), n, c);
        uint64_t diff = x > y ? x - y : y - x;
        d = gcd(diff, n);
        
        if (d == n) {
            x = rand() % (n - 2) + 2;
            y = x;
            c = rand() % (n - 1) + 1;
            d = 1;
        }
    }
    return d;
}

bool PQFactorizer::factorize(const std::string& pq_hex, uint64_t& p, uint64_t& q) {
    uint64_t n = hexToUint64(pq_hex);
    if (n == 0) return false;

    uint64_t factor = pollard_rho(n);
    uint64_t other_factor = n / factor;

    if (factor > other_factor) {
        std::swap(factor, other_factor);
    }

    p = factor;
    q = other_factor;

    return true;
}