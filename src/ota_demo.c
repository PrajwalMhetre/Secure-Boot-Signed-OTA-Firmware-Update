#include "secure_boot.h"

#include <openssl/sha.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int read_text(const char *path, char *value, size_t value_size)
{
    FILE *file = fopen(path, "r");
    if (!file)
        return -1;
    if (!fgets(value, (int)value_size, file)) {
        fclose(file);
        return -1;
    }
    fclose(file);
    value[strcspn(value, "\r\n")] = '\0';
    return 0;
}

static int write_text(const char *path, const char *value)
{
    FILE *file = fopen(path, "w");
    if (!file)
        return -1;
    if (fprintf(file, "%s", value) < 0) {
        fclose(file);
        return -1;
    }
    fclose(file);
    return 0;
}

static int copy_file(const char *source, const char *destination)
{
    FILE *in = fopen(source, "rb");
    FILE *out;
    char buffer[4096];
    size_t count;
    int read_error = 0;

    if (!in)
        return -1;
    out = fopen(destination, "wb");
    if (!out) {
        fclose(in);
        return -1;
    }
    while ((count = fread(buffer, 1, sizeof(buffer), in)) > 0) {
        if (fwrite(buffer, 1, count, out) != count) {
            fclose(in);
            fclose(out);
            return -1;
        }
    }
    read_error = ferror(in);
    if (fflush(out) != 0) {
        fclose(in);
        fclose(out);
        return -1;
    }
    fclose(in);
    fclose(out);
    return read_error ? -1 : 0;
}

static uint32_t read_counter(const char *path)
{
    char value[32];
    return read_text(path, value, sizeof(value)) == 0
        ? (uint32_t)strtoul(value, NULL, 10)
        : 0;
}

static int boot(const char *staging, const char *active,
                const char *pending, const char *counter)
{
    char pending_version_text[32];
    uint32_t pending_version;

    if (read_text(pending, pending_version_text,
                  sizeof(pending_version_text)) == 0) {
        pending_version = (uint32_t)strtoul(pending_version_text, NULL, 10);
        if (copy_file(staging, active) != 0) {
            fprintf(stderr, "Recovery copy failed; retrying on next boot.\n");
            return 1;
        }

        /* Commit occurs only after the active slot copy succeeds. */
        if (write_text(counter, pending_version_text) != 0)
            return 1;
        remove(pending);
        remove(staging);
        printf("Recovered and committed firmware version %u\n",
               pending_version);
    }
    if (access(active, F_OK) != 0) {
        fprintf(stderr, "No active firmware found.\n");
        return 1;
    }
    printf("Booted firmware version %u\n", read_counter(counter));
    return 0;
}

static int install(const char *package, const char *public_key,
                   const char *staging, const char *pending,
                   const char *counter)
{
    ota_image_info_t info;
    uint32_t minimum = read_counter(counter);
    char version_text[32];

    if (ota_verify_package(package, public_key, minimum, &info) != 0) {
        fprintf(stderr, "Update rejected: integrity, signature, or rollback check failed\n");
        return 1;
    }
    if (ota_extract_firmware(package, staging, &info) != 0) {
        fprintf(stderr, "Could not stage firmware\n");
        return 1;
    }
    snprintf(version_text, sizeof(version_text), "%u\n", info.version);
    if (write_text(pending, version_text) != 0) {
        remove(staging);
        fprintf(stderr, "Could not record pending update\n");
        return 1;
    }
    printf("Staged firmware version %u; reboot to commit\n", info.version);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "verify") == 0)
        return ota_verify_package(argv[2], argv[3], 0, &(ota_image_info_t){0}) == 0
            ? 0 : 1;

    if (argc == 7 && strcmp(argv[1], "install") == 0)
        return install(argv[2], argv[3], argv[4], argv[5], argv[6]);

    if (argc == 6 && strcmp(argv[1], "boot") == 0)
        return boot(argv[2], argv[3], argv[4], argv[5]);

    fprintf(stderr,
            "Usage:\n"
            "  ota_demo verify PACKAGE PUBLIC_KEY\n"
            "  ota_demo install PACKAGE PUBLIC_KEY STAGING PENDING COUNTER\n"
            "  ota_demo boot STAGING ACTIVE PENDING COUNTER\n");
    return 2;
}
