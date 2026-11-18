/* Installing macOS on a fresh virtual Mac, the way Virtualization.framework's
   VZMacOSInstaller does: the machine boots its ROM in DFU mode and shows up
   as a USB device, and a standard restore (personalized with Apple's signing
   server for this machine's ECID, then the restore OS writes the disk) runs
   over that link. The restore tools are the open-source libirecovery,
   usbmuxd and idevicerestore, unmodified apart from the boot-ROM exploit left
   out, talking to the guest through host/libusb_shim.c. Nothing of Apple's is
   decrypted or patched here: encrypted images go to the guest as they are, and
   the restore OS asks for its keys itself (the host just fetches the URL). */

#include "install.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "idevicerestore/src/idevicerestore.h"
#include "idevicerestore/src/log.h"

/* libimobiledevice has its own debug channel, off unless asked. It is exported by
 * the shared library but not declared in the shipped headers, so the prototype
 * lives here. */
extern void idevice_set_debug_level(int level);
#include "usb_host.h"

int usbmuxd_main(int argc, char **argv);

static HvInstallProgress g_progress;
static void *g_progress_user;
static char g_ipsw[1024], g_cache[1024], g_mux[64];
static uint64_t g_ecid;
static volatile int g_result = 1; /* 1 running, 0 done, < 0 failed */

static void *mux_thread(void *arg) {
    (void)arg;
    char *argv[] = {"usbmuxd", "-f", "-p", "-P", "NONE", "-S", g_mux, "-C", g_cache, NULL};
    int argc = 9;
    if (getenv("HV_INSTALL_LOG")) {
        /* One -v per usbmuxd log level above LL_ERROR. Two shows what the device
         * complains about; MBOOT_USBMUXD_VERBOSE=3 adds its own internals as
         * well, which is what makes the guest's relayed log records visible in
         * quantity (usbmuxd/src/device.c:596-623 prints them under a Device %d
         * heading at LL_WARNING and LL_INFO). */
        int extra = 2;
        const char *want = getenv("MBOOT_USBMUXD_VERBOSE");
        if (want) {
            int n = atoi(want);
            if (n >= 0 && n <= 6) extra = n;
        }
        static char *v[16];
        int i = 0;
        v[i++] = "usbmuxd"; v[i++] = "-f";
        for (int k = 0; k < extra; k++) v[i++] = "-v";
        v[i++] = "-p"; v[i++] = "-P"; v[i++] = "NONE"; v[i++] = "-S"; v[i++] = g_mux;
        v[i++] = "-C"; v[i++] = g_cache; v[i] = NULL;
        usbmuxd_main(i, v);
    } else {
        usbmuxd_main(argc, argv);
    }
    fprintf(stderr, "install: usbmuxd stopped\n");
    return NULL;
}

static void progress(int step, double p, void *user) {
    (void)user;
    if (g_progress) g_progress(step, p, g_progress_user);
}

static void *restore_thread(void *arg) {
    (void)arg;
    struct idevicerestore_client_t *c = idevicerestore_client_new();
    if (!c) {
        g_result = -1;
        return NULL;
    }
    int flags = FLAG_ERASE;
    if (getenv("HV_INSTALL_LOG")) flags |= FLAG_DEBUG;
    /* MBOOT_IDEVICE_LOG raises both logs this attempt reads: idevicerestore's own
     * (log_level is a global, and its default stops at LL_INFO, which is why an
     * attempt can end with no line at all between "Waiting for device to enter
     * restore mode" and silence) and libimobiledevice's debug_info channel, which
     * is where the service connection and plist exchange actually happen.
     * It takes a level name (error|warning|notice|info|verbose|debug); any other
     * non-empty value means debug, which is what it always meant. Run 197 is the
     * argument for running a stall with this on: it froze in the middle of a
     * filesystem payload and the transcript contained nothing about what the
     * guest's asr was saying while it froze, because that exchange is only
     * printed at LL_DEBUG. */
    const char *mboot_idev_log = getenv("MBOOT_IDEVICE_LOG");
    if (mboot_idev_log && *mboot_idev_log) {
        static const struct { const char *name; enum loglevel level; } mboot_levels[] = {
            { "error", LL_ERROR }, { "warning", LL_WARNING }, { "notice", LL_NOTICE },
            { "info", LL_INFO }, { "verbose", LL_VERBOSE }, { "debug", LL_DEBUG }
        };
        enum loglevel wanted = LL_DEBUG;
        for (unsigned i = 0; i < sizeof(mboot_levels) / sizeof(mboot_levels[0]); i++) {
            if (!strcasecmp(mboot_idev_log, mboot_levels[i].name)) {
                wanted = mboot_levels[i].level;
                break;
            }
        }
        log_level = wanted;
        idevice_set_debug_level(wanted == LL_DEBUG ? 4 : 0);
        fprintf(stderr, "install: idevicerestore log_level=%s, libimobiledevice debug=%d\n",
                (wanted == LL_DEBUG ? "debug" : (wanted == LL_VERBOSE ? "verbose" : "lower")),
                wanted == LL_DEBUG ? 4 : 0);
    }
    idevicerestore_set_flags(c, flags);
    idevicerestore_set_ipsw(c, g_ipsw);
    idevicerestore_set_cache_path(c, g_cache);
    if (g_ecid) idevicerestore_set_ecid(c, g_ecid);
    idevicerestore_set_progress_callback(c, progress, NULL);
    int r = idevicerestore_start(c);
    fprintf(stderr, "install: restore finished: %d\n", r);
    idevicerestore_client_free(c);
    g_result = r == 0 ? 0 : -1;
    if (g_progress) g_progress(r == 0 ? HV_INSTALL_DONE : HV_INSTALL_FAILED, 1.0, g_progress_user);
    return NULL;
}

int hv_install_start(HvVirtioUsb *usb, const char *ipsw, const char *workdir, uint64_t ecid, HvInstallProgress cb,
                     void *user) {
    if (!usb) return -1;
    snprintf(g_ipsw, sizeof g_ipsw, "%s", ipsw);
    snprintf(g_cache, sizeof g_cache, "%s", workdir);
    /* A private usbmuxd on loopback; the restore tools find it through this. */
    int port = 27100 + (int)(getpid() % 800);
    snprintf(g_mux, sizeof g_mux, "127.0.0.1:%d", port);
    setenv("USBMUXD_SOCKET_ADDRESS", g_mux, 1);
    g_ecid = ecid;
    g_progress = cb;
    g_progress_user = user;
    hv_libusb_shim_attach(usb);
    pthread_t t;
    if (pthread_create(&t, NULL, mux_thread, NULL) != 0) return -1;
    pthread_detach(t);
    usleep(300000);
    if (pthread_create(&t, NULL, restore_thread, NULL) != 0) return -1;
    pthread_detach(t);
    return 0;
}

int hv_install_result(void) { return g_result; }
