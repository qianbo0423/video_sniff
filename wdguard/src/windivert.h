#pragma once

// Minimal dynamically-loaded WinDivert wrapper (no import library needed
// with MinGW). Mirrors the subset of windivert.h that wdguard uses.
// Requires WinDivert.dll (+ the signed WinDivert64.sys) next to the exe.

#include <windows.h>

namespace wd {

typedef struct {
    INT64 Timestamp;
    UINT32 Layer : 8;
    UINT32 Event : 8;
    UINT32 Sniffed : 1;
    UINT32 Outbound : 1;
    UINT32 Loopback : 1;
    UINT32 Impostor : 1;
    UINT32 IPv6 : 1;
    UINT32 IPChecksum : 1;
    UINT32 TCPChecksum : 1;
    UINT32 UDPChecksum : 1;
    UINT32 Reserved1 : 8;
    UINT32 Reserved2;
    union {
        struct { UINT32 IfIdx; UINT32 SubIfIdx; } Network;
        UINT8 Reserved3[64];
    };
} ADDRESS, *PADDRESS;

typedef enum { LAYER_NETWORK = 0 } Layer;

#define FLAG_SNIFF 0x0001

typedef HANDLE (*OPEN_FN)(const char *, Layer, INT16, UINT64);
typedef BOOL (*RECV_FN)(HANDLE, PADDRESS, PVOID, UINT, UINT *);
typedef BOOL (*SEND_FN)(HANDLE, PADDRESS, PVOID, UINT, UINT *);
typedef BOOL (*CLOSE_FN)(HANDLE);
typedef BOOL (*CALC_CHECKSUMS_FN)(PVOID, UINT, PADDRESS, UINT64);

struct Api {
    OPEN_FN open = nullptr;
    RECV_FN recv = nullptr;
    SEND_FN send = nullptr;
    CLOSE_FN close = nullptr;
    CALC_CHECKSUMS_FN calcChecksums = nullptr;
};

// Loads WinDivert.dll and resolves the functions. Returns false on failure
// (GetLastError()-style reason in *err).
bool load(Api &api, const char **err);

} // namespace wd
