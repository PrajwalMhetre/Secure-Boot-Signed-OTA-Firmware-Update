#include "secure_boot.h"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define OTA_MAGIC "SOTAOTA1"
#define OTA_HEADER_SIZE 56U

typedef struct {
    char magic[8];
    uint32_t version;
    uint32_t firmware_size;
    uint8_t firmware_hash[32];
    uint32_t signature_size;
    uint32_t reserved;
} ota_header_t;

static uint32_t read_u32_le(const uint8_t *p)
{
    return (uint32_t)p[0]
         | (uint32_t)p[1] << 8
         | (uint32_t)p[2] << 16
         | (uint32_t)p[3] << 24;
}

static int read_file(const char *path, uint8_t **data, size_t *size)
{
    FILE *file = fopen(path, "rb");
    long length;

    if (!file)
        return -1;
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return -1;
    }
    length = ftell(file);
    if (length < 0 || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return -1;
    }

    *data = malloc((size_t)length);
    if (!*data) {
        fclose(file);
        return -1;
    }
    if ((size_t)length != fread(*data, 1, (size_t)length, file)) {
        free(*data);
        *data = NULL;
        fclose(file);
        return -1;
    }
    fclose(file);
    *size = (size_t)length;
    return 0;
}

static int parse_header(const uint8_t *data, size_t size,
                        ota_header_t *header)
{
    if (size < OTA_HEADER_SIZE)
        return -1;
    memcpy(header->magic, data, 8);
    if (memcmp(header->magic, OTA_MAGIC, 8) != 0)
        return -1;

    header->version = read_u32_le(data + 8);
    header->firmware_size = read_u32_le(data + 12);
    memcpy(header->firmware_hash, data + 16, 32);
    header->signature_size = read_u32_le(data + 48);
    header->reserved = read_u32_le(data + 52);

    if (header->firmware_size == 0 ||
        header->firmware_size > OTA_MAX_FIRMWARE_SIZE ||
        header->signature_size == 0 ||
        header->reserved != 0 ||
        size != OTA_HEADER_SIZE + (size_t)header->signature_size +
                         (size_t)header->firmware_size)
        return -1;
    return 0;
}

int ota_verify_package(const char *package_path,
                       const char *public_key_path,
                       uint32_t minimum_version,
                       ota_image_info_t *info)
{
    uint8_t *data = NULL;
    size_t size = 0;
    ota_header_t header;
    const uint8_t *signature;
    const uint8_t *firmware;
    uint8_t hash[32];
    FILE *key_file = NULL;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *verify_ctx = NULL;
    int result = -1;

    if (!package_path || !public_key_path || !info)
        return -1;
    if (read_file(package_path, &data, &size) != 0)
        return -1;
    if (parse_header(data, size, &header) != 0)
        goto done;
    if (header.version < minimum_version)
        goto done;

    signature = data + OTA_HEADER_SIZE;
    firmware = signature + header.signature_size;
    SHA256(firmware, header.firmware_size, hash);
    if (memcmp(hash, header.firmware_hash, 32) != 0)
        goto done;

    key_file = fopen(public_key_path, "rb");
    if (!key_file)
        goto done;
    key = PEM_read_PUBKEY(key_file, NULL, NULL, NULL);
    if (!key)
        goto done;

    verify_ctx = EVP_MD_CTX_new();
    if (!verify_ctx ||
        EVP_DigestVerifyInit(verify_ctx, NULL, EVP_sha256(), NULL, key) != 1 ||
        EVP_DigestVerifyUpdate(verify_ctx, data, 48U) != 1 ||
        EVP_DigestVerifyUpdate(verify_ctx, firmware,
                               header.firmware_size) != 1 ||
        EVP_DigestVerifyFinal(verify_ctx, signature,
                              header.signature_size) != 1)
        goto done;

    info->version = header.version;
    info->firmware_size = header.firmware_size;
    memcpy(info->firmware_hash, header.firmware_hash, 32);
    result = 0;

done:
    EVP_MD_CTX_free(verify_ctx);
    EVP_PKEY_free(key);
    if (key_file)
        fclose(key_file);
    free(data);
    return result;
}

int ota_extract_firmware(const char *package_path,
                         const char *staging_path,
                         ota_image_info_t *info)
{
    uint8_t *data = NULL;
    size_t size = 0;
    ota_header_t header;
    FILE *output = NULL;
    int result = -1;

    if (!package_path || !staging_path || !info)
        return -1;
    if (read_file(package_path, &data, &size) != 0)
        return -1;
    if (parse_header(data, size, &header) != 0)
        goto done;
    if (header.firmware_size != info->firmware_size ||
        header.version != info->version ||
        memcmp(header.firmware_hash, info->firmware_hash, 32) != 0)
        goto done;

    output = fopen(staging_path, "wb");
    if (!output)
        goto done;
    if (fwrite(data + OTA_HEADER_SIZE + header.signature_size, 1,
               header.firmware_size, output) != header.firmware_size ||
        fflush(output) != 0)
        goto done;
    result = 0;

done:
    if (output)
        fclose(output);
    free(data);
    return result;
}
