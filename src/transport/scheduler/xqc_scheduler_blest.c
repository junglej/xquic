#include "src/transport/scheduler/xqc_scheduler_blest.h"
#include "src/transport/scheduler/xqc_scheduler_common.h"
#include "src/transport/xqc_send_ctl.h"

typedef struct {
    double lambda;
} xqc_blest_t;

static size_t          xqc_blest_scheduler_size(void);
static void            xqc_blest_scheduler_init(void *scheduler, xqc_log_t *log,
                                                xqc_scheduler_params_t *params);
static xqc_path_ctx_t *xqc_blest_get_path(void             *scheduler,
                                          xqc_connection_t *conn,
                                          xqc_packet_out_t *po, int check,
                                          int reinject, xqc_bool_t *blocked);

static size_t
xqc_blest_scheduler_size(void)
{
    return sizeof(xqc_blest_t);
}

static void
xqc_blest_scheduler_init(void *scheduler, xqc_log_t *log,
                         xqc_scheduler_params_t *params)
{
    (void)log;
    (void)params;
    xqc_blest_t *blest = scheduler;
    blest->lambda = 1.0;
}

uint64_t
xqc_blest_send_window(const xqc_connection_t *conn)
{
    /* Enqueued bytes consume MAX_DATA credit before scheduling. */
    uint64_t limit = conn->conn_flow_ctl.fc_max_data_can_send;
    uint64_t acked = conn->conn_flow_ctl.fc_data_acked;
    return limit > acked ? limit - acked : 0;
}

double
xqc_blest_scheduler_lambda(const void *scheduler)
{
    const xqc_blest_t *blest = scheduler;
    return blest->lambda;
}

void
xqc_blest_scheduler_on_hol(xqc_connection_t *conn, int hol_occurred)
{
    if (!conn || !conn->scheduler || !conn->scheduler_callback
        || conn->scheduler_callback->xqc_scheduler_init
               != xqc_blest_scheduler_init)
    {
        return;
    }
    xqc_blest_t *blest = conn->scheduler;
    double       next = blest->lambda + (hol_occurred ? 0.05 : -0.01);
    blest->lambda = xqc_max(1.0, xqc_min(1.2, next));
}

static xqc_path_ctx_t *
xqc_blest_get_path(void *scheduler, xqc_connection_t *conn,
                   xqc_packet_out_t *po, int check, int reinject,
                   xqc_bool_t *blocked)
{
    xqc_scheduler_pair_t pair;
    if (!xqc_scheduler_get_pair(conn, po, check, reinject, &pair)) {
        return xqc_minrtt_scheduler_cb.xqc_scheduler_get_path(
            NULL, conn, po, check, reinject, blocked);
    }

    unsigned        i = pair.fast;
    xqc_path_ctx_t *fast = pair.path[i];
    xqc_send_ctl_t *ctl = fast->path_send_ctl;
    double          rf = xqc_send_ctl_get_srtt(ctl);
    double          rs = xqc_send_ctl_get_srtt(pair.path[!i]->path_send_ctl);
    xqc_bool_t      wait = XQC_FALSE;
    if (!pair.open[i] && pair.open[!i] && rf > 0 && rs > rf
        && (ctl->ctl_bytes_in_flight || fast->path_schedule_bytes))
    {
        /* Ferlin et al., Eq. 1. Subtract in bytes without unsigned wrap. */
        double   avail = xqc_blest_send_window(conn);
        double   r = rs / rf;
        double   mss = conn->pkt_out_size;
        double   cwnd = xqc_scheduler_window(fast).cwnd;
        double   flight = xqc_scheduler_window(pair.path[!i]).flight;
        double   x = (cwnd + mss * (r - 1) / 2) * r;
        wait = cwnd > 0 && mss > 0
               && xqc_blest_scheduler_lambda(scheduler) * x
                      > avail - flight - mss;
    }
    return xqc_scheduler_choose(&pair, i, wait, blocked);
}

const xqc_scheduler_callback_t xqc_blest_scheduler_cb = {
    .xqc_scheduler_size = xqc_blest_scheduler_size,
    .xqc_scheduler_init = xqc_blest_scheduler_init,
    .xqc_scheduler_get_path = xqc_blest_get_path,
};
