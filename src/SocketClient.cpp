#include "../include/SocketClient.h"
#include <iostream>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>

SocketClient::SocketClient() : sock(-1), isConnected(false) {}

SocketClient::~SocketClient() {
    closeConnection();
}

bool SocketClient::connectToServer(const std::string& ip, int port) {
    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock == -1) return false;

    struct timeval tv;
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);

    struct sockaddr_in server;
    server.sin_addr.s_addr = inet_addr(ip.c_str());
    server.sin_family = AF_INET;
    server.sin_port = htons(port);

    if (connect(sock, (struct sockaddr *)&server, sizeof(server)) < 0) {
        closeConnection();
        return false;
    }

    isConnected = true;
    return true;
}

bool SocketClient::sendByte(uint8_t byte) {
    if (!isConnected) return false;
    return send(sock, &byte, 1, 0) == 1;
}

bool SocketClient::sendData(const std::vector<uint8_t>& data) {
    if (!isConnected || data.empty()) return false;
    int bytes_sent = send(sock, data.data(), data.size(), 0);
    return bytes_sent == data.size();
}

std::vector<uint8_t> SocketClient::receiveData(int bufferSize) {
    std::vector<uint8_t> buffer(bufferSize);
    int bytes_received = recv(sock, buffer.data(), bufferSize, 0);
    
    if (bytes_received > 0) {
        buffer.resize(bytes_received);
    } else {
        buffer.clear();
    }
    return buffer;
}

void SocketClient::closeConnection() {
    if (sock != -1) {
        close(sock);
        sock = -1;
        isConnected = false;
    }
}