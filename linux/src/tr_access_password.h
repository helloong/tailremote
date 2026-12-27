#pragma once

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TR_ACCESS_MIN_PASSWORD 6
#define TR_ACCESS_GRANT_CAP    65  /* 64 hex digits */
#define TR_ACCESS_RECORD_CAP   192

bool tr_access_password_valid(const char *password);
bool tr_access_random_grant(char out[TR_ACCESS_GRANT_CAP]);

/* Salted PBKDF2-HMAC-SHA256 record. */
bool tr_access_password_hash(const char *password, char out[TR_ACCESS_RECORD_CAP]);
/* False for a record this version cannot read, so a damaged one keeps viewers out. */
bool tr_access_password_matches(const char *password, const char *record);

/* Empty when no password is set. A file that exists but cannot be read gives text no password matches. */
void tr_access_password_load(char out[TR_ACCESS_RECORD_CAP]);
/* An empty record removes the password. */
bool tr_access_password_save(const char *record);

#ifdef __cplusplus
}
#endif
