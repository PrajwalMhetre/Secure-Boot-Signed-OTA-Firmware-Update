#include "secure_boot.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

int main(void)
{
    ota_image_info_t info;

    assert(ota_verify_package("missing.bin", "missing.pem", 0, &info) != 0);
    assert(ota_verify_package(NULL, NULL, 0, NULL) != 0);
    puts("secure_boot basic tests passed");
    return 0;
}
