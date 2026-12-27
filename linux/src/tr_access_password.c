#include "tr_access_password.h"
#include "tr_settings.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PREFIX     "pbkdf2-sha256-600000:"
#define PREFIX_LEN (sizeof(PREFIX) - 1)
#define ITERATIONS 600000
#define SALT_LEN   (TR_ACCESS_GRANT_CAP - 1)
#define MAX_BYTES  256
#define RECORD_LEN (PREFIX_LEN + SALT_LEN + 1 + 64)

static void to_hex(const unsigned char bytes[32], char out[65]) {
    for (int i = 0; i < 32; ++i) snprintf(out + i * 2, 3, "%02x", bytes[i]);
}

static bool derive(const char *password, const char *salt, char out[65]) {
    unsigned char key[32];
    if (PKCS5_PBKDF2_HMAC(password, (int)strlen(password), (const unsigned char *)salt, (int)SALT_LEN,
                          ITERATIONS, EVP_sha256(), sizeof(key), key) != 1) return false;
    to_hex(key, out);
    return true;
}

bool tr_access_password_valid(const char *password) {
    size_t characters = 0;
    for (const char *p = password; *p; ++p) characters += ((unsigned char)*p & 0xC0) != 0x80;
    return characters >= TR_ACCESS_MIN_PASSWORD && strlen(password) <= MAX_BYTES;
}

bool tr_access_random_grant(char out[TR_ACCESS_GRANT_CAP]) {
    unsigned char bytes[32];
    if (RAND_bytes(bytes, sizeof(bytes)) != 1) return false;
    to_hex(bytes, out);
    return true;
}

bool tr_access_password_hash(const char *password, char out[TR_ACCESS_RECORD_CAP]) {
    char salt[TR_ACCESS_GRANT_CAP], key[65];
    if (!tr_access_random_grant(salt) || !derive(password, salt, key)) return false;
    snprintf(out, TR_ACCESS_RECORD_CAP, PREFIX "%s:%s", salt, key);
    return true;
}

bool tr_access_password_matches(const char *password, const char *record) {
    if (strlen(password) > MAX_BYTES || strlen(record) != RECORD_LEN ||
        strncmp(record, PREFIX, PREFIX_LEN) != 0 || record[PREFIX_LEN + SALT_LEN] != ':') return false;
    char key[65];
    return derive(password, record + PREFIX_LEN, key) &&
           CRYPTO_memcmp(key, record + PREFIX_LEN + SALT_LEN + 1, 64) == 0;
}

static bool record_path(char *out, size_t cap) {
    if (!tr_settings_path(out, cap)) return false;
    char *slash = strrchr(out, '/');
    size_t dir = slash ? (size_t)(slash - out) + 1 : 0;
    int n = snprintf(out + dir, cap - dir, "access.key");
    return n > 0 && (size_t)n < cap - dir;
}

void tr_access_password_load(char out[TR_ACCESS_RECORD_CAP]) {
    out[0] = '\0';
    char path[PATH_MAX];
    if (!record_path(path, sizeof(path))) return;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0 && (errno == ENOENT || errno == ENOTDIR)) return;
    struct stat st;
    ssize_t n = -1;
    if (fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid()) {
        n = read(fd, out, TR_ACCESS_RECORD_CAP - 1);
    }
    if (fd >= 0) close(fd);
    out[n > 0 ? n : 0] = '\0';
    out[strcspn(out, "\r\n")] = '\0';
    if (!out[0]) snprintf(out, TR_ACCESS_RECORD_CAP, "unreadable");
}

bool tr_access_password_save(const char *record) {
    char path[PATH_MAX];
    if (!record_path(path, sizeof(path))) return false;
    if (!record[0]) return unlink(path) == 0 || errno == ENOENT;
    char line[TR_ACCESS_RECORD_CAP + 1];
    int n = snprintf(line, sizeof(line), "%s\n", record);
    return tr_settings_write_atomic_0600(path, line, (size_t)n);
}
