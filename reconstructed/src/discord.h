#pragma once

/* Scans Discord/DiscordCanary/PTB and Chromium profile Local Storage leveldb
 * files for plaintext and dQw4w9WgXcQ-encrypted tokens, decrypts the latter
 * with the profile's v10 key and writes unique tokens to staging\discord.txt. */
int discord_dump(const char *staging);
