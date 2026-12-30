#pragma once

// Dynamic loader for wpcap.dll on Windows so the executable can start even
// when Npcap is not installed: wpcap.dll is resolved with LoadLibrary at the
// moment a capture/file-reading entry point runs, instead of sitting in the
// import table. Callers must run dynpcap::ensureLoaded() once before using
// any pcap_* function; the macros below redirect those calls to the resolved
// pointers. On Unix libpcap is a normal system library and is linked
// directly, so the macros and loader are compiled only under Q_OS_WIN.

#include <QString>

#include <pcap.h>

#ifdef Q_OS_WIN

namespace dynpcap {

// Loads wpcap.dll and resolves every function pointer. Returns false with
// *error set to a user-readable message when Npcap is missing or too old.
bool ensureLoaded(QString *error = nullptr);

extern pcap_t *(*p_open_live)(const char *, int, int, int, char *);
extern pcap_t *(*p_open_dead)(int, int);
extern pcap_t *(*p_open_offline)(const char *, char *);
extern int (*p_next_ex)(pcap_t *, struct pcap_pkthdr **, const u_char **);
extern int (*p_setnonblock)(pcap_t *, int, char *);
extern int (*p_stats)(pcap_t *, struct pcap_stat *);
extern int (*p_compile)(pcap_t *, struct bpf_program *, const char *, int,
                        bpf_u_int32);
extern int (*p_setfilter)(pcap_t *, struct bpf_program *);
extern void (*p_freecode)(struct bpf_program *);
extern int (*p_datalink)(pcap_t *);
extern const char *(*p_datalink_val_to_name)(int);
extern int (*p_findalldevs)(pcap_if_t **, char *);
extern void (*p_freealldevs)(pcap_if_t *);
extern char *(*p_geterr)(pcap_t *);
extern void (*p_close)(pcap_t *);
extern pcap_dumper_t *(*p_dump_open)(pcap_t *, const char *);
extern void (*p_dump)(u_char *, const struct pcap_pkthdr *, const u_char *);
extern void (*p_dump_close)(pcap_dumper_t *);
extern int (*p_offline_filter)(const struct bpf_program *,
                               const struct pcap_pkthdr *, const u_char *);

#define pcap_open_live dynpcap::p_open_live
#define pcap_open_dead dynpcap::p_open_dead
#define pcap_open_offline dynpcap::p_open_offline
#define pcap_next_ex dynpcap::p_next_ex
#define pcap_setnonblock dynpcap::p_setnonblock
#define pcap_stats dynpcap::p_stats
#define pcap_compile dynpcap::p_compile
#define pcap_setfilter dynpcap::p_setfilter
#define pcap_freecode dynpcap::p_freecode
#define pcap_datalink dynpcap::p_datalink
#define pcap_datalink_val_to_name dynpcap::p_datalink_val_to_name
#define pcap_findalldevs dynpcap::p_findalldevs
#define pcap_freealldevs dynpcap::p_freealldevs
#define pcap_geterr dynpcap::p_geterr
#define pcap_close dynpcap::p_close
#define pcap_dump_open dynpcap::p_dump_open
#define pcap_dump dynpcap::p_dump
#define pcap_dump_close dynpcap::p_dump_close
#define pcap_offline_filter dynpcap::p_offline_filter

} // namespace dynpcap

#else
namespace dynpcap { inline bool ensureLoaded(QString * = nullptr) { return true; } }
#endif // Q_OS_WIN
