#pragma once

// Minimal declarations for the Windows Packet Monitor (pktmon) realtime
// streaming API. The API has no public SDK header or import library; the
// structures and entry points below follow the documented PktMonApi.dll ABI
// (PACKETMONITOR_API_VERSION_1_0) and are loaded dynamically.

#ifdef _WIN32

#include <windows.h>

#include <QByteArray>
#include <QString>
#include <QVector>

#ifdef _MSC_VER
#include <cstddef>
#define PKTMON_OFFSETOF(type, member) offsetof(type, member)
#else
#include <cstddef>
#define PKTMON_OFFSETOF(type, member) __builtin_offsetof(type, member)
#endif

namespace PktMonSdk {

constexpr UINT32 kApiVersion = 0x00010000u; // PACKETMONITOR_API_VERSION_1_0

constexpr UINT32 kDataSourceKindAll = 0;              // PacketMonitorDataSourceKindAll
constexpr UINT32 kDataSourceKindNetworkInterface = 1; // PacketMonitorDataSourceKindNetworkInterface

constexpr UINT16 kPayloadUnknown = 0;
constexpr UINT16 kPayloadEthernet = 1;
constexpr UINT16 kPayloadWiFi = 2;
constexpr UINT16 kPayloadIP = 3;

union IpAddress {
    ULONG IPv4;
    UCHAR IPv4_bytes[4];
    ULONGLONG IPv6[2];
    UCHAR IPv6_bytes[16];
};

struct DataSourceSpecification {
    UINT32 Kind;
    WCHAR Name[64];
    WCHAR Description[128];
    UINT32 Id;
    UINT32 SecondaryId;
    UINT32 ParentId;
    UINT32 IsPresentValue;
    union {
        GUID Guid;
        IpAddress IpAddress;
        UCHAR MacAddress[6];
    } Detail;
};

struct DataSourceList {
    UINT32 NumDataSources;
    const DataSourceSpecification *DataSources[1];
};

struct StreamMetadata {
    UINT64 PktGroupId;
    UINT16 PktCount;
    UINT16 AppearanceCount;
    UINT16 DirectionName;
    UINT16 PacketType;
    UINT16 ComponentId;
    UINT16 EdgeId;
    UINT16 Reserved;
    UINT32 DropReason;
    UINT32 DropLocation;
    UINT16 Processor;
    LARGE_INTEGER TimeStamp;
};

struct StreamDataDescriptor {
    const void *Data;
    UINT32 DataSize;
    UINT32 MetadataOffset;
    UINT32 PacketOffset;
    UINT32 PacketLength;
    UINT32 MissedPacketWriteCount;
    UINT32 MissedPacketReadCount;
};

enum StreamEventKind {
    StreamEventStarted = 0,
    StreamEventStopped = 1,
    StreamEventFatalError = 2,
    StreamEventProcessInfo = 3
};

union StreamEventInfo {
    struct {
        ULONG PacketBufferSizeInBytes;
        UINT16 TruncationSize;
    } StreamStartInfo;
    struct {
        BOOLEAN IsFatalError;
        DWORD Reason;
    } StreamStopInfo;
    struct {
        BOOLEAN IsWarning;
        DWORD Reason;
        UINT64 PacketLength;
    } StreamProcessInfo;
};

typedef VOID (CALLBACK *StreamDataCallback)(void *context,
                                            const StreamDataDescriptor *data);
typedef VOID (CALLBACK *StreamEventCallback)(void *context,
                                             const StreamEventInfo *info,
                                             StreamEventKind kind);

struct RealtimeStreamConfiguration {
    void *UserContext;
    StreamEventCallback EventCallback;
    StreamDataCallback DataCallback;
    UINT16 BufferSizeMultiplier;
    UINT16 TruncationSize;
};

#ifdef _WIN64
static_assert(sizeof(DataSourceSpecification) == 424, "pktmon data source ABI");
static_assert(PKTMON_OFFSETOF(DataSourceSpecification, Detail) == 408,
              "pktmon data source detail offset");
static_assert(sizeof(DataSourceList) == 16, "pktmon data source list ABI");
static_assert(sizeof(StreamMetadata) == 48, "pktmon stream metadata ABI");
static_assert(PKTMON_OFFSETOF(StreamMetadata, PacketType) == 14,
              "pktmon packet type offset");
static_assert(PKTMON_OFFSETOF(StreamMetadata, ComponentId) == 16,
              "pktmon component id offset");
static_assert(PKTMON_OFFSETOF(StreamMetadata, DropReason) == 24,
              "pktmon drop reason offset");
static_assert(PKTMON_OFFSETOF(StreamMetadata, TimeStamp) == 40,
              "pktmon timestamp offset");
static_assert(sizeof(StreamDataDescriptor) == 32, "pktmon stream descriptor ABI");
static_assert(sizeof(StreamEventInfo) == 16, "pktmon stream event ABI");
static_assert(sizeof(RealtimeStreamConfiguration) == 32,
              "pktmon stream configuration ABI");
#endif

typedef HRESULT (WINAPI *InitializeFn)(UINT32 apiVersion, void *reserved,
                                       void **handle);
typedef VOID (WINAPI *UninitializeFn)(void *handle);
typedef HRESULT (WINAPI *CreateLiveSessionFn)(void *handle, PCWSTR name,
                                              void **session);
typedef VOID (WINAPI *CloseSessionHandleFn)(void *session);
typedef HRESULT (WINAPI *SetSessionActiveFn)(void *session, BOOLEAN active);
typedef HRESULT (WINAPI *EnumDataSourcesFn)(void *handle, UINT32 sourceKind,
                                            BOOLEAN showHidden,
                                            SIZE_T bufferCapacity,
                                            SIZE_T *bytesNeeded,
                                            void *dataSourceList);
typedef HRESULT (WINAPI *AddSingleDataSourceToSessionFn)(
    void *session, const DataSourceSpecification *dataSource);
typedef HRESULT (WINAPI *CreateRealtimeStreamFn)(
    void *handle, const RealtimeStreamConfiguration *configuration,
    void **realtimeStream);
typedef VOID (WINAPI *CloseRealtimeStreamFn)(void *realtimeStream);
typedef HRESULT (WINAPI *AttachOutputToSessionFn)(void *session,
                                                  void *outputHandle);

inline QString hresultString(HRESULT hr)
{
    return QStringLiteral("0x%1")
        .arg(quint32(hr), 8, 16, QLatin1Char('0'));
}

inline QString hresultHint(HRESULT hr)
{
    if (hr == E_ACCESSDENIED || hr == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED))
        return QStringLiteral("（需要管理员权限，请确认已通过 UAC 提权）");
    return QString();
}

template <typename Fn>
inline bool loadExport(HMODULE module, const char *name, Fn *out, QString *error)
{
    FARPROC proc = GetProcAddress(module, name);
    if (!proc) {
        if (error)
            *error = QStringLiteral("PktMonApi.dll 缺少导出函数 %1")
                         .arg(QString::fromLatin1(name));
        return false;
    }
    *out = reinterpret_cast<Fn>(reinterpret_cast<void *>(proc));
    return true;
}

struct Api {
    HMODULE module = nullptr;
    InitializeFn Initialize = nullptr;
    UninitializeFn Uninitialize = nullptr;
    CreateLiveSessionFn CreateLiveSession = nullptr;
    CloseSessionHandleFn CloseSessionHandle = nullptr;
    SetSessionActiveFn SetSessionActive = nullptr;
    EnumDataSourcesFn EnumDataSources = nullptr;
    AddSingleDataSourceToSessionFn AddSingleDataSourceToSession = nullptr;
    CreateRealtimeStreamFn CreateRealtimeStream = nullptr;
    CloseRealtimeStreamFn CloseRealtimeStream = nullptr;
    AttachOutputToSessionFn AttachOutputToSession = nullptr;

    bool load(QString *error)
    {
        module = LoadLibraryW(L"PktMonApi.dll");
        if (!module) {
            if (error)
                *error = QStringLiteral(
                             "无法加载 PktMonApi.dll（错误 %1），需要 Windows 10 2004 "
                             "及以上版本")
                             .arg(GetLastError());
            return false;
        }
        if (!loadExport(module, "PacketMonitorInitialize", &Initialize, error)
            || !loadExport(module, "PacketMonitorUninitialize", &Uninitialize, error)
            || !loadExport(module, "PacketMonitorCreateLiveSession",
                           &CreateLiveSession, error)
            || !loadExport(module, "PacketMonitorCloseSessionHandle",
                           &CloseSessionHandle, error)
            || !loadExport(module, "PacketMonitorSetSessionActive",
                           &SetSessionActive, error)
            || !loadExport(module, "PacketMonitorEnumDataSources",
                           &EnumDataSources, error)
            || !loadExport(module, "PacketMonitorAddSingleDataSourceToSession",
                           &AddSingleDataSourceToSession, error)
            || !loadExport(module, "PacketMonitorCreateRealtimeStream",
                           &CreateRealtimeStream, error)
            || !loadExport(module, "PacketMonitorCloseRealtimeStream",
                           &CloseRealtimeStream, error)
            || !loadExport(module, "PacketMonitorAttachOutputToSession",
                           &AttachOutputToSession, error)) {
            unload();
            return false;
        }
        return true;
    }

    void unload()
    {
        Initialize = nullptr;
        Uninitialize = nullptr;
        CreateLiveSession = nullptr;
        CloseSessionHandle = nullptr;
        SetSessionActive = nullptr;
        EnumDataSources = nullptr;
        AddSingleDataSourceToSession = nullptr;
        CreateRealtimeStream = nullptr;
        CloseRealtimeStream = nullptr;
        AttachOutputToSession = nullptr;
        if (module) {
            FreeLibrary(module);
            module = nullptr;
        }
    }
};

inline bool enumerateDataSources(const Api &api, void *handle, UINT32 kind,
                                 QVector<DataSourceSpecification> *out,
                                 QString *error)
{
    out->clear();
    SIZE_T needed = 0;
    api.EnumDataSources(handle, kind, FALSE, 0, &needed, nullptr);
    if (needed == 0 || needed > 64u * 1024u * 1024u) {
        if (error)
            *error = QStringLiteral("PacketMonitorEnumDataSources 返回了无效的数据源长度：%1")
                         .arg(needed);
        return false;
    }

    QByteArray buffer(int(needed), '\0');
    for (int attempt = 0; attempt < 3; ++attempt) {
        const SIZE_T capacity = SIZE_T(buffer.size());
        SIZE_T neededNow = 0;
        const HRESULT hr = api.EnumDataSources(handle, kind, FALSE, capacity,
                                               &neededNow, buffer.data());
        if (SUCCEEDED(hr)) {
            const auto *list =
                reinterpret_cast<const DataSourceList *>(buffer.constData());
            const char *base = buffer.constData();
            const char *end = base + buffer.size();
            const SIZE_T headerBytes =
                PKTMON_OFFSETOF(DataSourceList, DataSources);
            if (list->NumDataSources > (buffer.size() - headerBytes)
                                          / sizeof(const DataSourceSpecification *)) {
                if (error)
                    *error = QStringLiteral("PacketMonitorEnumDataSources 返回了无效的数据源数量");
                return false;
            }
            out->reserve(int(list->NumDataSources));
            for (UINT32 i = 0; i < list->NumDataSources; ++i) {
                const DataSourceSpecification *spec = list->DataSources[i];
                const char *p = reinterpret_cast<const char *>(spec);
                if (!spec || p < base
                    || size_t(end - p) < sizeof(DataSourceSpecification)) {
                    if (error)
                        *error = QStringLiteral("PacketMonitorEnumDataSources 返回了无效的数据源指针");
                    out->clear();
                    return false;
                }
                out->append(*spec);
            }
            return true;
        }
        if (neededNow > capacity && neededNow <= 64u * 1024u * 1024u) {
            buffer.resize(int(neededNow));
            continue;
        }
        if (error)
            *error = QStringLiteral("PacketMonitorEnumDataSources 失败（HRESULT %1）%2")
                         .arg(hresultString(hr), hresultHint(hr));
        return false;
    }

    if (error)
        *error = QStringLiteral("枚举 pktmon 数据源时列表发生变化，请重试");
    return false;
}

} // namespace PktMonSdk

#endif // _WIN32
