#pragma once
#include <vector>
#include <cstdint>
#include <string>

class SocketClient {
private:
    int sock;
    bool isConnected;

public:
    SocketClient();
    ~SocketClient();

    bool connectToServer(const std::string& ip, int port);
    bool sendData(const std::vector<uint8_t>& data);
    bool sendByte(uint8_t byte);
    std::vector<uint8_t> receiveData(int bufferSize = 4096);
    void closeConnection();
};