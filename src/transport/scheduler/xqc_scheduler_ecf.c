#include "src/transport/scheduler/xqc_scheduler_ecf.h"
#include "src/transport/scheduler/xqc_scheduler_common.h"
#include "src/transport/xqc_send_ctl.h"

typedef struct {
    uint64_t   fast_id;
    xqc_bool_t waiting;
} xqc_ecf_t;

static size_t          xqc_ecf_scheduler_size(void);
static void            xqc_ecf_scheduler_init(void *scheduler, xqc_log_t *log,
                                              xqc_scheduler_params_t *params);
static xqc_path_ctx_t *xqc_ecf_get_path(void *scheduler, xqc_connection_t *conn,
                                        xqc_packet_out_t *po, int check,
                                        int reinject, xqc_bool_t *blocked);

static size_t
xqc_ecf_scheduler_size(void)
{
    return sizeof(xqc_ecf_t);
}

static void
xqc_ecf_scheduler_init(void *scheduler, xqc_log_t *log,
                       xqc_scheduler_params_t *params)
{
    (void)log;
    (void)params;
    memset(scheduler, 0, sizeof(xqc_ecf_t));
}

static xqc_path_ctx_t *
xqc_ecf_get_path(void *scheduler, xqc_connection_t *conn, xqc_packet_out_t *po,
                 int check, int reinject, xqc_bool_t *blocked)
{
    xqc_ecf_t           *ecf = scheduler;
    xqc_scheduler_pair_t pair;
    if (!xqc_scheduler_get_pair(conn, po, check, reinject, &pair)) {
        return xqc_minrtt_scheduler_cb.xqc_scheduler_get_path(
            NULL, conn, po, check, reinject, blocked);
    }

    unsigned        i = pair.fast;
    xqc_path_ctx_t *fast = pair.path[i];
    xqc_path_ctx_t *slow = pair.path[!i];
    xqc_send_ctl_t *f = fast->path_send_ctl;
    xqc_send_ctl_t *s = slow->path_send_ctl;

    if (pair.open[i] || ecf->fast_id != fast->path_id) {
        ecf->waiting = XQC_FALSE;
    }
    ecf->fast_id = fast->path_id;
    if (!pair.open[i] && pair.open[!i]) {
        /* Lim et al., Algorithm 1. Preserve hysteresis across dual stalls. */
        double beta = ecf->waiting ? 0.25 : 0;
        double delta = xqc_max(f->ctl_rttvar, s->ctl_rttvar);
        double k = xqc_conn_get_unscheduled_bytes(conn);
        double cf = xqc_scheduler_window(fast).cwnd;
        double cs = xqc_scheduler_window(slow).cwnd;
        double rf = xqc_send_ctl_get_srtt(f);
        double rs = xqc_send_ctl_get_srtt(s);
        ecf->waiting = k > 0 && rf > 0 && rs > 0 && cf > 0 && cs > 0
                       && (f->ctl_bytes_in_flight || fast->path_schedule_bytes)
                       && (1 + k / cf) * rf < (1 + beta) * (rs + delta)
                       && k / cs * rs >= 2 * rf + delta;
    }
    return xqc_scheduler_choose(&pair, i, ecf->waiting, blocked);
}

const xqc_scheduler_callback_t xqc_ecf_scheduler_cb = {
    .xqc_scheduler_size = xqc_ecf_scheduler_size,
    .xqc_scheduler_init = xqc_ecf_scheduler_init,
    .xqc_scheduler_get_path = xqc_ecf_get_path,
};
