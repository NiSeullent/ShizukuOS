/* SPDX-License-Identifier: GPL-2.0-only
 * kernel32.dll: the user's time zone. The platform clock is UTC. The zone is a Windows time zone key name kept in the
 * user's profile (<profile>\AppData\Roaming\Shizuku\timezone), because the registry is not saved across restarts; without
 * one it is Korea Standard Time. SetTimeZoneInformation and SetDynamicTimeZoneInformation change it, and running programs
 * see the change within a second. */
#include "k32.h"

enum { RULE_NONE, RULE_US, RULE_EU, RULE_AU, RULE_NZ };

typedef struct {
    const char *key;                    /* the Windows key name; also the standard name */
    short bias;                         /* minutes: UTC = local + bias */
    unsigned char rule, eu_hour;        /* EU: the local hour summer time starts */
} zone_t;

static const zone_t zones[] = {
    { "Korea Standard Time", -540, RULE_NONE, 0 },                  /* first: the default */
    { "UTC", 0, RULE_NONE, 0 },
    { "Hawaiian Standard Time", 600, RULE_NONE, 0 },
    { "Alaskan Standard Time", 540, RULE_US, 0 },
    { "Pacific Standard Time", 480, RULE_US, 0 },
    { "Mountain Standard Time", 420, RULE_US, 0 },
    { "Central Standard Time", 360, RULE_US, 0 },
    { "Eastern Standard Time", 300, RULE_US, 0 },
    { "E. South America Standard Time", 180, RULE_NONE, 0 },
    { "GMT Standard Time", 0, RULE_EU, 1 },
    { "W. Europe Standard Time", -60, RULE_EU, 2 },
    { "Romance Standard Time", -60, RULE_EU, 2 },
    { "Russian Standard Time", -180, RULE_NONE, 0 },
    { "Arabian Standard Time", -240, RULE_NONE, 0 },
    { "India Standard Time", -330, RULE_NONE, 0 },
    { "SE Asia Standard Time", -420, RULE_NONE, 0 },
    { "China Standard Time", -480, RULE_NONE, 0 },
    { "Singapore Standard Time", -480, RULE_NONE, 0 },
    { "Tokyo Standard Time", -540, RULE_NONE, 0 },
    { "AUS Eastern Standard Time", -600, RULE_AU, 0 },
    { "New Zealand Standard Time", -720, RULE_NZ, 0 },
};
#define NZONES (int)(sizeof zones / sizeof zones[0])

static volatile int g_zone;             /* index into zones */
static volatile ULONGLONG g_read_at;    /* GetTickCount64 of the last read, 0: never */

/* "<profile>\AppData\Roaming\Shizuku\timezone"; make: create the directories. 0 without a profile. */
static int zone_path(WCHAR *path, int make)
{
    static const WCHAR var[] = L"USERPROFILE";
    static const WCHAR *const part[] = { L"\\AppData", L"\\Roaming", L"\\Shizuku", L"\\timezone" };
    DWORD n = GetEnvironmentVariableW(var, path, MAX_PATH - 40);
    unsigned i;
    size_t k;
    if (!n || n >= MAX_PATH - 40) return 0;
    for (i = 0; i < 4; ++i) {
        for (k = 0; part[i][k]; ++k) path[n++] = part[i][k];
        path[n] = 0;
        if (make && i < 3) CreateDirectoryW(path, 0);
    }
    return 1;
}

static int name_is(const WCHAR *w, const char *a)
{
    while (*a && *w == (WCHAR)(unsigned char)*a) { ++w; ++a; }
    return !*a && !*w;
}

static int read_zone(void)
{
    WCHAR path[MAX_PATH];
    char text[64];
    DWORD got = 0, saved = GetLastError();
    HANDLE h;
    int i = 0, z;
    if (zone_path(path, 0)) {
        h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
        if (h != INVALID_HANDLE_VALUE) {
            if (!ReadFile(h, text, sizeof text - 1, &got, 0)) got = 0;
            CloseHandle(h);
        }
    }
    shz_set_last_error(saved);                              /* asking the time never changes the caller's error */
    while (got && (text[got - 1] == '\n' || text[got - 1] == '\r' || text[got - 1] == ' ')) --got;
    text[got] = 0;
    for (z = 0; z < NZONES; ++z) {
        for (i = 0; zones[z].key[i] && zones[z].key[i] == text[i]; ++i) { }
        if (!zones[z].key[i] && !text[i]) return z;
    }
    return 0;
}

static const zone_t *current_zone(void)
{
    const ULONGLONG now = GetTickCount64() | 1;
    if (!g_read_at || now - g_read_at >= 1000) {
        g_zone = read_zone();
        g_read_at = now;
    }
    return &zones[g_zone];
}

static void rule(SYSTEMTIME *s, WORD month, WORD week, WORD hour) { s->wMonth = month; s->wDay = week; s->wHour = hour; }

static void names(const zone_t *z, WCHAR *standard, WCHAR *daylight)        /* WCHAR[32] each */
{
    int i;
    for (i = 0; z->key[i] && i < 31; ++i) standard[i] = daylight[i] = (WCHAR)(unsigned char)z->key[i];
    for (i = 0; i + 8 <= 31 && z->key[i]; ++i)                          /* "... Daylight Time": the same length */
        if (z->key[i] == 'S' && z->key[i + 1] == 't' && z->key[i + 2] == 'a' && z->key[i + 3] == 'n') {
            static const char d[] = "Daylight";
            int k;
            for (k = 0; k < 8; ++k) daylight[i + k] = (WCHAR)d[k];
            break;
        }
}

static DWORD fill(const zone_t *z, TIME_ZONE_INFORMATION *tz)
{
    SYSTEMTIME now, local;
    memset(tz, 0, sizeof *tz);
    tz->Bias = z->bias;
    names(z, tz->StandardName, tz->DaylightName);
    switch (z->rule) {
    case RULE_US: rule(&tz->DaylightDate, 3, 2, 2); rule(&tz->StandardDate, 11, 1, 2); break;
    case RULE_EU: rule(&tz->DaylightDate, 3, 5, z->eu_hour); rule(&tz->StandardDate, 10, 5, (WORD)(z->eu_hour + 1)); break;
    case RULE_AU: rule(&tz->DaylightDate, 10, 1, 2); rule(&tz->StandardDate, 4, 1, 3); break;
    case RULE_NZ: rule(&tz->DaylightDate, 9, 5, 2); rule(&tz->StandardDate, 4, 1, 3); break;
    default: return TIME_ZONE_ID_UNKNOWN;
    }
    tz->DaylightBias = -60;
    GetSystemTime(&now);
    if (!SystemTimeToTzSpecificLocalTime(tz, &now, &local)) return TIME_ZONE_ID_UNKNOWN;
    {                                                     /* daylight time now: local is ahead of standard time */
        FILETIME a, b;
        LONGLONG diff;
        SystemTimeToFileTime(&now, &a);
        SystemTimeToFileTime(&local, &b);
        diff = (LONGLONG)(((ULONGLONG)b.dwHighDateTime << 32 | b.dwLowDateTime) - ((ULONGLONG)a.dwHighDateTime << 32 | a.dwLowDateTime));
        return diff == -(LONGLONG)z->bias * 600000000ll ? TIME_ZONE_ID_STANDARD : TIME_ZONE_ID_DAYLIGHT;
    }
}

K32API DWORD WINAPI GetTimeZoneInformation(LPTIME_ZONE_INFORMATION tz)
{
    if (!tz) { shz_set_last_error(ERROR_INVALID_PARAMETER); return TIME_ZONE_ID_INVALID; }
    return fill(current_zone(), tz);
}

K32API DWORD WINAPI GetDynamicTimeZoneInformation(PDYNAMIC_TIME_ZONE_INFORMATION d)
{
    TIME_ZONE_INFORMATION tz;
    const zone_t *z = current_zone();
    DWORD id;
    int i;
    if (!d) { shz_set_last_error(ERROR_INVALID_PARAMETER); return TIME_ZONE_ID_INVALID; }
    id = fill(z, &tz);
    memset(d, 0, sizeof *d);
    d->Bias = tz.Bias;
    memcpy(d->StandardName, tz.StandardName, sizeof d->StandardName);
    d->StandardDate = tz.StandardDate;
    d->StandardBias = tz.StandardBias;
    memcpy(d->DaylightName, tz.DaylightName, sizeof d->DaylightName);
    d->DaylightDate = tz.DaylightDate;
    d->DaylightBias = tz.DaylightBias;
    for (i = 0; z->key[i] && i < 127; ++i) d->TimeZoneKeyName[i] = (WCHAR)(unsigned char)z->key[i];
    d->DynamicDaylightTimeDisabled = FALSE;
    return id;
}

/* The zone a caller describes: by key name, else by standard name, else the first with the same bias and summer time. */
static int match(const WCHAR *key, const WCHAR *standard, LONG bias, int daylight)
{
    int z;
    if (key && key[0]) {
        for (z = 0; z < NZONES; ++z) if (name_is(key, zones[z].key)) return z;
        return -1;
    }
    for (z = 0; z < NZONES; ++z) if (name_is(standard, zones[z].key)) return z;
    for (z = 0; z < NZONES; ++z) if (zones[z].bias == bias && (zones[z].rule != RULE_NONE) == daylight) return z;
    return -1;
}

static BOOL store(int z)
{
    WCHAR path[MAX_PATH];
    HANDLE h;
    DWORD n = 0, put = 0;
    if (z < 0) { shz_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!zone_path(path, 1)) { shz_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    while (zones[z].key[n]) ++n;
    if (!WriteFile(h, zones[z].key, n, &put, 0) || put != n) { CloseHandle(h); return FALSE; }
    CloseHandle(h);
    g_zone = z;
    g_read_at = GetTickCount64() | 1;
    return TRUE;
}

K32API BOOL WINAPI SetTimeZoneInformation(const TIME_ZONE_INFORMATION *tz)
{
    if (!tz) { shz_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return store(match(0, tz->StandardName, tz->Bias, tz->DaylightDate.wMonth != 0));
}

K32API BOOL WINAPI SetDynamicTimeZoneInformation(const DYNAMIC_TIME_ZONE_INFORMATION *d)
{
    if (!d) { shz_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return store(match(d->TimeZoneKeyName, d->StandardName, d->Bias, d->DaylightDate.wMonth != 0));
}
