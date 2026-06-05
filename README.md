# GramCpp

**GramCpp** is a lightweight, educational C++ client that demonstrates the initial authorization steps of the **Telegram MTProto protocol**. It handles raw TCP socket connections, payload serialization, and the complex cryptographic handshake required to communicate with Telegram servers.

## Features

- **TCP Socket Communication**: Connects directly to Telegram's datacenter.
- **Abridged Protocol**: Uses the `0xef` byte indicator for the MTProto Abridged version.
- **TL Serialization**: Builds and parses Type Language (TL) payloads manually.
- **PQ Factorization**: Implements **Pollard's rho algorithm** to efficiently factorize the server's `pq` value into its prime factors `p` and `q`.
- **Cryptography**: Utilizes OpenSSL for SHA-1 hashing, CSPRNG (Random Bytes), and RSA encryption.
- **MTProto Handshake**: 
  - Sends `req_pq_multi` and parses `ResPQ`.
  - Sends `req_DH_params` (RSA encrypted) and parses `Server_DH_params_ok`.

## Project Structure

| Component | Files (`include/` & `src/`) | Description |
| :--- | :--- | :--- |
| **Main** | `main.cpp` | The entry point. Orchestrates the connection, handshake flow, and handles responses. |
| **Network** | `SocketClient` | A basic TCP socket wrapper for connecting, sending, and receiving raw byte streams. |
| **Cryptography**| `Crypto` | Wrapper around OpenSSL for `RAND_bytes`, `SHA1`, and `RSA_public_encrypt`. |
| **Math / Logic**| `PQFactorizer` | Mathematical logic to factorize the `pq` hex string into `p` and `q` primes using Pollard's rho. |
| **Auth Builder**| `MTProtoAuth` | Handles Little-Endian byte serialization and builds the exact binary payloads for requests. |
| **TL Parser** | `MTProtoParser` | Parses the raw binary responses from the server into structured C++ structs (`ResPQ`, `ServerDHParamsOk`). |

## Prerequisites

To compile and run this project, you need a C++ compiler (`g++`) and the **OpenSSL** development libraries installed on your system.

**For Ubuntu/Debian:**
```bash
sudo apt update
sudo apt install g++ libssl-dev
Compilation & Execution
Since the project uses OpenSSL, you must link the ssl and crypto libraries during compilation. Run the following command from the root directory of the project:

Bash
# 1. Compile the source code
g++ src/*.cpp -I include -lssl -lcrypto -o gramcpp

# 2. Run the executable
./gramcpp
Disclaimer
This project is built for educational purposes to understand how the MTProto authorization mechanism works under the hood. The server IP and RSA Public Keys are hardcoded for demonstration purposes.
