#include "windivert.h"

namespace wd {

bool load(Api &api, const char **err)
{
    static HMODULE mod = nullptr;
    if (!mod) {
        mod = LoadLibraryA("WinDivert.dll");
        if (!mod) {
            *err = "cannot load WinDivert.dll (run as administrator from the "
                   "wdguard/bin directory)";
            return false;
        }
    }
    api.open = (OPEN_FN)(void *)GetProcAddress(mod, "WinDivertOpen");
    api.recv = (RECV_FN)(void *)GetProcAddress(mod, "WinDivertRecv");
    api.send = (SEND_FN)(void *)GetProcAddress(mod, "WinDivertSend");
    api.close = (CLOSE_FN)(void *)GetProcAddress(mod, "WinDivertClose");
    api.calcChecksums =
        (CALC_CHECKSUMS_FN)(void *)GetProcAddress(mod, "WinDivertHelperCalcChecksums");
    if (!api.open || !api.recv || !api.send || !api.close || !api.calcChecksums) {
        *err = "WinDivert.dll is missing expected exports";
        return false;
    }
    return true;
}

} // namespace wd
