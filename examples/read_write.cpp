// Connect, write a few bytes to DB2, read them back, read two regions at once, and read
// what the CPU reports about itself.
//
//   s7commplus-example-cpp HOST [PORT [SHA256]]
//
// With the SHA-256 fingerprint of the PLC's certificate the session runs over TLS.
//
// Writes to DB2 at offset 0: use an isolated, non-safety-critical PLC or the emulator.
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <vector>

#include "s7commplus/s7commplus.hpp"

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: s7commplus-example-cpp HOST [PORT [SHA256]]\n";
        return 2;
    }
    s7commplus::ConnectOptions options;
    options.host = argv[1];
    if (argc > 2) options.port = static_cast<std::uint16_t>(std::atoi(argv[2]));
    if (argc > 3) {
        options.use_tls = true;
        options.tls_cert_fingerprint = argv[3];
    }
    try {
        s7commplus::Client client;
        client.connect(options);
        std::cout << "connected: V" << client.protocol_version() << ", session " << client.session_id()
                  << (client.tls_active() ? ", TLS" : "") << '\n';
        const std::vector<std::uint8_t> written{0x12, 0x34, 0x56, 0x78};
        client.db_write(2, 0, written);
        if (client.db_read(2, 0, 4) != written) {
            std::cerr << "read back differs\n";
            return 1;
        }
        std::vector<s7commplus::DbItem> items(2);
        items[0].db = 1;
        items[0].data.resize(2);
        items[1].db = 2;
        items[1].data.resize(4);
        if (!client.db_read_multi(items) || items[1].data != written) {
            std::cerr << "multi-item read failed\n";
            return 1;
        }
        std::printf("DB1.0: %02x %02x\n", items[0].data[0], items[0].data[1]);
        const s7commplus::Identification id = client.read_identification();
        std::printf("CPU %s, firmware %s, %s\n", id.order_number.value_or("?").c_str(), id.firmware.value_or("?").c_str(),
                    client.cpu_state() == S7COMMPLUS_CPU_RUN ? "RUN" : "not in RUN");
        client.disconnect();
    } catch (const s7commplus::Error& error) {
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
