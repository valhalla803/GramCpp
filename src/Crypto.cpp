#include "../include/Crypto.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#include <openssl/rand.h>
#include <openssl/bn.h>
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

std::vector<uint8_t> Crypto::aesIgeDecrypt(const std::vector<uint8_t>& ciphertext, const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv) {
    std::vector<uint8_t> plaintext(ciphertext.size());
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(ctx, EVP_aes_256_ecb(), NULL, key.data(), NULL);
    EVP_CIPHER_CTX_set_padding(ctx, 0);

    std::vector<uint8_t> iv1(iv.begin(), iv.begin() + 16);
    std::vector<uint8_t> iv2(iv.begin() + 16, iv.begin() + 32);

    for (size_t i = 0; i < ciphertext.size(); i += 16) {
        std::vector<uint8_t> block(16);
        for(int j = 0; j < 16; j++) block[j] = ciphertext[i+j] ^ iv2[j];

        int outl;
        EVP_DecryptUpdate(ctx, plaintext.data() + i, &outl, block.data(), 16);

        for(int j = 0; j < 16; j++) plaintext[i+j] ^= iv1[j];

        iv1 = std::vector<uint8_t>(ciphertext.begin() + i, ciphertext.begin() + i + 16);
        iv2 = std::vector<uint8_t>(plaintext.begin() + i, plaintext.begin() + i + 16);
    }
    EVP_CIPHER_CTX_free(ctx);
    return plaintext;
}

std::vector<uint8_t> Crypto::aesIgeEncrypt(const std::vector<uint8_t>& plaintext, const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv) {
    std::vector<uint8_t> ciphertext(plaintext.size());
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_ecb(), NULL, key.data(), NULL);
    EVP_CIPHER_CTX_set_padding(ctx, 0);

    std::vector<uint8_t> iv1(iv.begin(), iv.begin() + 16);
    std::vector<uint8_t> iv2(iv.begin() + 16, iv.begin() + 32);

    for (size_t i = 0; i < plaintext.size(); i += 16) {
        std::vector<uint8_t> block(16);
        for(int j = 0; j < 16; j++) block[j] = plaintext[i+j] ^ iv1[j];

        int outl;
        EVP_EncryptUpdate(ctx, ciphertext.data() + i, &outl, block.data(), 16);

        for(int j = 0; j < 16; j++) ciphertext[i+j] ^= iv2[j];

        iv1 = std::vector<uint8_t>(plaintext.begin() + i, plaintext.begin() + i + 16);
        iv2 = std::vector<uint8_t>(ciphertext.begin() + i, ciphertext.begin() + i + 16);
    }
    EVP_CIPHER_CTX_free(ctx);
    return ciphertext;
}

std::vector<uint8_t> Crypto::modExp(const std::vector<uint8_t>& base, const std::vector<uint8_t>& exp, const std::vector<uint8_t>& mod) {
    BIGNUM *b_base = BN_bin2bn(base.data(), base.size(), NULL);
    BIGNUM *b_exp = BN_bin2bn(exp.data(), exp.size(), NULL);
    BIGNUM *b_mod = BN_bin2bn(mod.data(), mod.size(), NULL);
    BIGNUM *b_res = BN_new();
    BN_CTX *ctx = BN_CTX_new();

    BN_mod_exp(b_res, b_base, b_exp, b_mod, ctx);

    int num_bytes = BN_num_bytes(b_res);
    std::vector<uint8_t> res(num_bytes);
    BN_bn2bin(b_res, res.data());

    BN_free(b_base);
    BN_free(b_exp);
    BN_free(b_mod);
    BN_free(b_res);
    BN_CTX_free(ctx);

    return res;
}

#pragma GCC diagnostic pop