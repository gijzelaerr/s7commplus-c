#include <s7commplus/s7commplus.hpp>
#include <cstdio>

int main() {
    s7commplus::Client client;
    std::printf("s7commplus %s, connected %d\n", s7commplus_version(), client.connected() ? 1 : 0);
    return 0;
}
