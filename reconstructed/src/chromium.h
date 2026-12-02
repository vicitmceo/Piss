#pragma once

/* Reads Chromium-profile "Login Data"/"Cookies", decrypts v10 entries with the
 * DPAPI-protected key from "Local State" and writes plaintext tables into
 * staging: passwords.txt (url|login|pass) and cookies.txt (domain|name|value).
 * Returns the number of decrypted rows. */
void chromium_begin(const char *staging);
int chromium_dump(const char *user_data_dir, const char *staging);
