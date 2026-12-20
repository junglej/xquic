#include "src/transport/scheduler/xqc_scheduler_mac.h"
#include "src/transport/scheduler/xqc_scheduler_common.h"
#include "src/transport/xqc_send_ctl.h"

typedef enum { XQC_MAC_RTT, XQC_MAC_ETA, XQC_MAC_ETA_WAIT } xqc_mac_mode_t;

typedef struct {
    xqc_mac_mode_t                mode;
    xqc_scheduler_mac_provider_fn provider;
    void                         *user_ctx;
    uint64_t                      preferred;
    uint64_t                      tau_us;
    uint64_t                      max_wait_us;
    uint64_t                      wait_start_us;
    uint64_t                      wait_timeouts;
    xqc_bool_t                    wait_active;
} xqc_mac_scheduler_t;

static size_t xqc_mac_size(void);
static void   xqc_mac_init(void *scheduler, xqc_mac_mode_t mode);
static void   xqc_mac_rtt_init(void *scheduler, xqc_log_t *log,
                               xqc_scheduler_params_t *params);
static void   xqc_mac_eta_init(void *scheduler, xqc_log_t *log,
                               xqc_scheduler_params_t *params);
static void   xqc_mac_eta_wait_init(void *scheduler, xqc_log_t *log,
                                    xqc_scheduler_params_t *params);
static void   xqc_mac_clear_wait(xqc_mac_scheduler_t *mac);
static xqc_mac_scheduler_t *xqc_mac_instance(xqc_connection_t *conn);
static xqc_path_ctx_t *xqc_mac_get_path(void *scheduler, xqc_connection_t *conn,
                                        xqc_packet_out_t *po, int check,
                                        int reinject, xqc_bool_t *blocked);

static size_t
xqc_mac_size(void)
{
    return sizeof(xqc_mac_scheduler_t);
}

static void
xqc_mac_init(void *scheduler, xqc_mac_mode_t mode)
{
    xqc_mac_scheduler_t *mac = scheduler;
    memset(mac, 0, sizeof(*mac));
    mac->mode = mode;
    mac->tau_us = 10000;
    mac->max_wait_us = 10000;
    mac->preferred = UINT64_MAX;
}

static void
xqc_mac_rtt_init(void *scheduler, xqc_log_t *log,
                 xqc_scheduler_params_t *params)
{
    (void)log;
    (void)params;
    xqc_mac_init(scheduler, XQC_MAC_RTT);
}

static void
xqc_mac_eta_init(void *scheduler, xqc_log_t *log,
                 xqc_scheduler_params_t *params)
{
    (void)log;
    (void)params;
    xqc_mac_init(scheduler, XQC_MAC_ETA);
}

static void
xqc_mac_eta_wait_init(void *scheduler, xqc_log_t *log,
                      xqc_scheduler_params_t *params)
{
    (void)log;
    (void)params;
    xqc_mac_init(scheduler, XQC_MAC_ETA_WAIT);
}

static xqc_mac_scheduler_t *
xqc_mac_instance(xqc_connection_t *conn)
{
    if (conn && conn->scheduler_callback
        && conn->scheduler_callback->xqc_scheduler_size == xqc_mac_size)
    {
        return conn->scheduler;
    }
    return NULL;
}

static void
xqc_mac_clear_wait(xqc_mac_scheduler_t *mac)
{
    mac->wait_active = XQC_FALSE;
    mac->wait_start_us = 0;
}

void
xqc_mac_scheduler_set_provider(xqc_connection_t             *conn,
                               xqc_scheduler_mac_provider_fn fn, void *user_ctx)
{
    xqc_mac_scheduler_t *mac = xqc_mac_instance(conn);
    if (mac) {
        mac->provider = fn;
        mac->user_ctx = user_ctx;
        xqc_mac_clear_wait(mac);
    }
}

void
xqc_mac_scheduler_set_wait_params(xqc_connection_t *conn, uint64_t tau_us,
                                  uint64_t max_wait_us)
{
    xqc_mac_scheduler_t *mac = xqc_mac_instance(conn);
    if (mac) {
        mac->tau_us = tau_us;
        mac->max_wait_us = max_wait_us;
    }
}

uint64_t
xqc_mac_scheduler_preferred(const void *scheduler)
{
    const xqc_mac_scheduler_t *mac = scheduler;
    return mac->preferred;
}

uint64_t
xqc_mac_scheduler_wait_timeouts(const void *scheduler)
{
    const xqc_mac_scheduler_t *mac = scheduler;
    return mac->wait_timeouts;
}

double
xqc_mac_eta_us(const xqc_path_mac_info_t *info, uint64_t srtt)
{
    if (!info->valid || !(info->rate_mbps > 0)) {
        return srtt;
    }
    uint64_t base = info->mac_rtt_min_us ? info->mac_rtt_min_us : 1000;
    double   bytes = info->mean_pkt_bytes > 0 ? info->mean_pkt_bytes : 1400.;
    return ((double)info->q_eff_pkts + 1.) * bytes * 8. / info->rate_mbps
           + xqc_max(500, xqc_min(base, 5000));
}

static xqc_path_ctx_t *
xqc_mac_get_path(void *scheduler, xqc_connection_t *conn, xqc_packet_out_t *po,
                 int check, int reinject, xqc_bool_t *blocked)
{
    xqc_mac_scheduler_t *mac = scheduler;
    xqc_scheduler_pair_t pair;
    xqc_path_mac_info_t  info[2] = {0};
    double               metric[2];

    /* Recovery may bypass a waiting payload without moving its deadline. */
    if (!mac->provider
        || !xqc_scheduler_get_pair(conn, po, check, reinject, &pair))
    {
        return xqc_minrtt_scheduler_cb.xqc_scheduler_get_path(
            NULL, conn, po, check, reinject, blocked);
    }
    for (unsigned i = 0; i < 2; i++) {
        if (!mac->provider(pair.path[i], mac->user_ctx, &info[i])) {
            xqc_mac_clear_wait(mac);
            return xqc_minrtt_scheduler_cb.xqc_scheduler_get_path(
                NULL, conn, po, check, reinject, blocked);
        }
        uint64_t srtt = xqc_send_ctl_get_srtt(pair.path[i]->path_send_ctl);
        if (mac->mode == XQC_MAC_RTT) {
            metric[i] = info[i].valid && info[i].mac_rtt_us ? info[i].mac_rtt_us
                                                            : srtt;
        } else {
            metric[i] = xqc_mac_eta_us(&info[i], srtt);
        }
    }
    unsigned f = metric[1] <= metric[0];
    unsigned s = !f;
    mac->preferred = pair.path[f]->path_id;
    if (mac->mode != XQC_MAC_ETA_WAIT || pair.open[f] || !pair.open[s]
        || !info[f].valid || !info[s].valid || !info[s].q_eff_pkts
        || metric[s] <= metric[f] + (double)mac->tau_us)
    {
        xqc_mac_clear_wait(mac);
        return xqc_scheduler_choose(&pair, f, XQC_FALSE, blocked);
    }

    uint64_t now = info[f].now_us;
    if (!mac->wait_active) {
        mac->wait_active = XQC_TRUE;
        mac->wait_start_us = now;
    }
    if (mac->max_wait_us && now >= mac->wait_start_us
        && now - mac->wait_start_us >= mac->max_wait_us)
    {
        mac->wait_timeouts++;
        xqc_mac_clear_wait(mac);
        return xqc_scheduler_choose(&pair, f, XQC_FALSE, blocked);
    }
    return xqc_scheduler_choose(&pair, f, XQC_TRUE, blocked);
}

const xqc_scheduler_callback_t xqc_mac_rtt_scheduler_cb = {
    .xqc_scheduler_size = xqc_mac_size,
    .xqc_scheduler_init = xqc_mac_rtt_init,
    .xqc_scheduler_get_path = xqc_mac_get_path,
};

const xqc_scheduler_callback_t xqc_mac_eta_scheduler_cb = {
    .xqc_scheduler_size = xqc_mac_size,
    .xqc_scheduler_init = xqc_mac_eta_init,
    .xqc_scheduler_get_path = xqc_mac_get_path,
};

const xqc_scheduler_callback_t xqc_mac_eta_wait_scheduler_cb = {
    .xqc_scheduler_size = xqc_mac_size,
    .xqc_scheduler_init = xqc_mac_eta_wait_init,
    .xqc_scheduler_get_path = xqc_mac_get_path,
};
