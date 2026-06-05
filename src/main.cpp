#include <iostream>
#include <iomanip>
#include "../include/SocketClient.h"
#include "../include/MTProtoAuth.h"
#include "../include/MTProtoParser.h"
#include "../include/PQFactorizer.h"

using namespace std;

static string extractHex(const vector<uint8_t>& vec) {
    string res;
    char buf[3];
    for (uint8_t b : vec) {
        snprintf(buf, sizeof(buf), "%02x", b);
        res += buf;
    }
    return res;
}

static vector<uint8_t> toBigNum(uint64_t val) {
    vector<uint8_t> res;
    for (int i = 7; i >= 0; --i) {
        uint8_t b = (val >> (i * 8)) & 0xFF;
        if (b != 0 || !res.empty()) res.push_back(b);
    }
    if (res.empty()) res.push_back(0);
    return res;
}

int main() {
    SocketClient telegramClient;
    string serverIP = "149.154.167.50";
    int serverPort = 443;

    string rsaPublicKey = 
        "-----BEGIN RSA PUBLIC KEY-----\n"
        "MIIBCgKCAQEAwVACPi9w23mF3tBkdZz+zwrzKOaaQdr01vAbU4E1pvkfj4sqDsm6\n"
        "lyDONS789sVoD/xCS9Y0hkkC3gtL1tSfTlgCMOOul9lcixlEKzwKENj1Yz/s7daS\n"
        "an9tqw3bfUV/nqgbhGX81v/+7RFAEd+RwFnK7a+XYl9sluzHRyVVaTTveB2GazTw\n"
        "Efzk2DWgkBluml8OREmvfraX3bkHZJTKX4EQSjBbbdJ2ZXIsRrYOXfaA+xayEGB+\n"
        "8hdlLmAjbCVfaigxX0CDqWeR1yFL9kwd9P0NsZRPsmoqVwMbMu7mStFai6aIhc3n\n"
        "Slv8kg9qv1m6XHVQY3PnEw+QQtqSIXklHwIDAQAB\n"
        "-----END RSA PUBLIC KEY-----\n";

    if (!telegramClient.connectToServer(serverIP, serverPort)) {
        cout << "{\n  \"error\": \"connection_failed\"\n}\n";
        return 1;
    }

    telegramClient.sendByte(0xef);

    vector<uint8_t> payload = MTProtoAuth::buildReqPqMultiPayload();
    telegramClient.sendByte(payload.size() / 4);
    telegramClient.sendData(payload);

    vector<uint8_t> response = telegramClient.receiveData();

    if (response.empty()) {
        cout << "{\n  \"error\": \"empty_response_req_pq\"\n}\n";
        telegramClient.closeConnection();
        return 1;
    }

    ResPQ parsedData = MTProtoParser::parseResPQ(response);
    string pq_hex = extractHex(parsedData.pq);
    uint64_t p = 0, q = 0;
    
    if (!PQFactorizer::factorize(pq_hex, p, q)) {
        cout << "{\n  \"error\": \"factorization_failed\"\n}\n";
        telegramClient.closeConnection();
        return 1;
    }

    vector<uint8_t> p_bytes = toBigNum(p);
    vector<uint8_t> q_bytes = toBigNum(q);

    uint64_t fingerprint = 0;
    for (uint64_t fp : parsedData.fingerprints) {
        if (fp == 0xc3b42b026ce86b21) {
            fingerprint = fp;
            break;
        }
    }
    
    if (fingerprint == 0) {
        cout << "{\n  \"error\": \"rsa_key_mismatch\"\n}\n";
        telegramClient.closeConnection();
        return 1;
    }

    vector<uint8_t> dh_payload = MTProtoAuth::buildReqDHParams(
        parsedData.nonce,
        parsedData.server_nonce,
        p_bytes,
        q_bytes,
        parsedData.pq,
        fingerprint,
        rsaPublicKey
    );

    if (dh_payload.size() < 100) {
        cout << "{\n  \"error\": \"rsa_encryption_failed\"\n}\n";
        telegramClient.closeConnection();
        return 1;
    }

    telegramClient.sendByte(dh_payload.size() / 4);
    telegramClient.sendData(dh_payload);

    vector<uint8_t> dh_response = telegramClient.receiveData();
    
    if (dh_response.empty()) {
        cout << "{\n  \"error\": \"timeout_or_empty_response\"\n}\n";
    } else if (dh_response.size() == 5) {
        int32_t errorCode = dh_response[1] | (dh_response[2] << 8) | (dh_response[3] << 16) | (dh_response[4] << 24);
        cout << "{\n  \"error\": \"telegram_transport_error\",\n  \"code\": " << errorCode << "\n}\n";
    } else if (dh_response.size() > 100) {
        ServerDHParamsOk parsedDH = MTProtoParser::parseServerDHParams(dh_response);
        cout << parsedDH << "\n";
    }

    telegramClient.closeConnection();
    return 0;
}