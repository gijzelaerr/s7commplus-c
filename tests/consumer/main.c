#include <s7commplus/s7commplus.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    s7commplus_client *client = s7commplus_client_new();
    s7commplus_client_free(client);
    printf("s7commplus %s\n", s7commplus_version());
    return strcmp(s7commplus_version(), S7COMMPLUS_VERSION_STRING) != 0;
}
