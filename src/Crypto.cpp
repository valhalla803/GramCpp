#include "../include/Crypto.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#include <openssl/rand.h>
#include <cstring>
#include <iostream>

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

std::vector<uint8_t> Crypto::generateRandomBytes(int length) {
    std::vector<uint8_t> buffer(length);
    RAND_bytes(buffer.data(), length);
    return buffer;
}

std::vector<uint8_t> Crypto::sha1(const std::vector<uint8_t>& data) {
    std::vector<uint8_t> hash(SHA_DIGEST_LENGTH);
    SHA1(data.data(), data.size(), hash.data());
    return hash;
}

std::vector<uint8_t> Crypto::rsaEncrypt(const std::vector<uint8_t>& data, const std::string& publicKeyPem) {
    BIO* bio = BIO_new_mem_buf(publicKeyPem.data(), -1);
    RSA* rsa = PEM_read_bio_RSAPublicKey(bio, NULL, NULL, NULL);
    BIO_free(bio);

    if (!rsa) return {};

    std::vector<uint8_t> padded_data(256, 0);
    if (data.size() <= 256) {
        memcpy(padded_data.data() + (256 - data.size()), data.data(), data.size());
    }

    std::vector<uint8_t> encrypted(RSA_size(rsa));
    int result = RSA_public_encrypt(padded_data.size(), padded_data.data(), encrypted.data(), rsa, RSA_NO_PADDING);
    RSA_free(rsa);

    if (result == -1) return {};
    return encrypted;
}

#pragma GCC diagnostic pop