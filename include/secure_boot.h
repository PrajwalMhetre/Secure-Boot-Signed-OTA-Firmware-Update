#ifndef SECURE_BOOT_H
#define SECURE_BOOT_H

#include <stdint.h>
#include <stddef.h>

#define OTA_MAX_FIRMWARE_SIZE (16U * 1024U * 1024U)

typedef struct {
    uint32_t version;
    uint32_t firmware_size;
    uint8_t firmware_hash[32];
} ota_image_info_t;

/* Verifies the package signature, SHA-256, and minimum accepted version. */
int ota_verify_package(const char *package_path,
                       const char *public_key_path,
                       uint32_t minimum_version,
                       ota_image_info_t *info);

/* Writes the firmware payload to staging_path. Call this after verification. */
int ota_extract_firmware(const char *package_path,
                         const char *staging_path,
                         ota_image_info_t *info);

#endif
