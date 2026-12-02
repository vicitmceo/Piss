#pragma once

/* Steam: copies ssfn* and config/*.vdf, then unwraps the JWT stored in
 * local.vdf (DPAPI, entropy = AccountName) and writes steam_jwt.txt
 * lines "account|jwt" into staging. Returns the number of tokens. */
int steam_dump(const char *staging);
