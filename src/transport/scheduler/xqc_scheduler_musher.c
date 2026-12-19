#include "src/transport/scheduler/xqc_scheduler_musher.h"
#include "src/transport/scheduler/xqc_scheduler_common.h"
#include "src/transport/xqc_send_ctl.h"

typedef enum {
    XQC_MU_MONITOR,
    XQC_MU_RIGHT,
    XQC_MU_LEFT,
    XQC_MU_CENTER,
    XQC_MU_WALK
} xqc_mu_mode_t;

typedef struct {
    xqc_mu_mode_t mode;
    xqc_usec_t    last;
    uint64_t      id[2];
    uint64_t      delivered[2];
    uint64_t      preferred;
    double        ratio;
    double        debt;
    double        center;
    double        best;
    double        backlog;
    double        right;
    unsigned      changes;
    unsigned      pressure;
    int           direction;
    xqc_bool_t    sampled;
} xqc_musher_t;

static size_t xqc_musher_scheduler_size(void);
static void   xqc_musher_scheduler_init(void *scheduler, xqc_log_t *log,
                                        xqc_scheduler_params_t *params);
static void xqc_musher_set(xqc_musher_t *mu, double ratio, xqc_mu_mode_t mode);
static void xqc_musher_settle(xqc_musher_t *mu);
static void xqc_musher_search(xqc_musher_t *mu, double throughput,
                              double backlog);
static void xqc_musher_update(xqc_musher_t *mu, xqc_connection_t *conn,
                              const xqc_scheduler_pair_t *pair);
static xqc_path_ctx_t *xqc_musher_get_path(void             *scheduler,
                                           xqc_connection_t *conn,
                                           xqc_packet_out_t *po, int check,
                                           int reinject, xqc_bool_t *blocked);

static size_t
xqc_musher_scheduler_size(void)
{
    return sizeof(xqc_musher_t);
}

static void
xqc_musher_scheduler_init(void *scheduler, xqc_log_t *log,
                          xqc_scheduler_params_t *params)
{
    (void)log;
    (void)params;
    xqc_musher_t *mu = scheduler;
    memset(mu, 0, sizeof(*mu));
    mu->ratio = 0.5;
}

double
xqc_musher_scheduler_ratio(const void *scheduler)
{
    const xqc_musher_t *mu = scheduler;
    return mu->ratio;
}

uint64_t
xqc_musher_scheduler_preferred(const void *scheduler)
{
    const xqc_musher_t *mu = scheduler;
    return mu->preferred;
}

static void
xqc_musher_set(xqc_musher_t *mu, double ratio, xqc_mu_mode_t mode)
{
    mu->ratio = xqc_max(0., xqc_min(1., ratio));
    mu->mode = mode;
    mu->debt = 0;
}

static void
xqc_musher_settle(xqc_musher_t *mu)
{
    xqc_musher_set(mu, mu->center, XQC_MU_MONITOR);
    mu->changes = 0;
    mu->pressure = 0;
}

/* Saha et al., Algorithm 1. Compare both neighbours, then walk from center. */
static void
xqc_musher_search(xqc_musher_t *mu, double throughput, double backlog)
{
    const double step = 0.05;
    double       next;

    switch (mu->mode) {
    case XQC_MU_MONITOR:
        if (fabs(throughput - mu->best) > 200.) {
            mu->changes++;
        } else if (fabs(backlog - mu->backlog) > 100000.) {
            mu->pressure++;
        } else {
            mu->changes = 0;
            mu->pressure = 0;
        }
        if (mu->changes < 3 && mu->pressure < 3) {
            return;
        }
        mu->center = mu->ratio;
        mu->best = throughput;
        mu->backlog = backlog;
        xqc_musher_set(mu, mu->ratio + step, XQC_MU_RIGHT);
        return;

    case XQC_MU_RIGHT:
        mu->right = throughput;
        xqc_musher_set(mu, mu->center - step, XQC_MU_LEFT);
        return;

    case XQC_MU_LEFT:
        if (throughput == mu->right) {
            xqc_musher_settle(mu);
            return;
        }
        mu->direction = throughput > mu->right ? -1 : 1;
        xqc_musher_set(mu, mu->center, XQC_MU_CENTER);
        return;

    case XQC_MU_WALK:
        if (throughput < mu->best) {
            xqc_musher_settle(mu);
            return;
        }
        break;

    case XQC_MU_CENTER:
        break;
    }

    mu->center = mu->ratio;
    mu->best = throughput;
    mu->backlog = backlog;
    next = mu->ratio + mu->direction * step;
    if ((mu->ratio == 0 && next < 0) || (mu->ratio == 1 && next > 1)) {
        xqc_musher_settle(mu);
        return;
    }
    xqc_musher_set(mu, next, XQC_MU_WALK);
}

static void
xqc_musher_update(xqc_musher_t *mu, xqc_connection_t *conn,
                  const xqc_scheduler_pair_t *pair)
{
    xqc_usec_t now = xqc_monotonic_timestamp();
    xqc_usec_t interval = mu->mode == XQC_MU_MONITOR ? 100000 : 200000;
    uint64_t   a = pair->path[0]->path_send_ctl->ctl_delivered;
    uint64_t   b = pair->path[1]->path_send_ctl->ctl_delivered;

    if (!mu->sampled || now < mu->last || a < mu->delivered[0]
        || b < mu->delivered[1] || mu->id[0] != pair->path[0]->path_id
        || mu->id[1] != pair->path[1]->path_id)
    {
        xqc_musher_scheduler_init(mu, NULL, NULL);
        mu->sampled = XQC_TRUE;
        mu->id[0] = pair->path[0]->path_id;
        mu->id[1] = pair->path[1]->path_id;
        mu->last = now;
        mu->delivered[0] = a;
        mu->delivered[1] = b;
        return;
    }
    if (now - mu->last < interval) {
        return;
    }

    double primary = b - mu->delivered[1];
    double total = primary + (a - mu->delivered[0]);
    double mbps = 8. * total / (now - mu->last);
    mu->last = now;
    mu->delivered[0] = a;
    mu->delivered[1] = b;
    if (total == 0) {
        return;
    }

    double backlog = xqc_conn_get_unscheduled_bytes(conn);
    if (mu->best == 0) {
        mu->center = primary / total;
        mu->best = mbps;
        mu->backlog = backlog;
        xqc_musher_settle(mu);
        return;
    }
    xqc_musher_search(mu, mbps, backlog);
}

static xqc_path_ctx_t *
xqc_musher_get_path(void *scheduler, xqc_connection_t *conn,
                    xqc_packet_out_t *po, int check, int reinject,
                    xqc_bool_t *blocked)
{
    xqc_scheduler_pair_t pair;
    if (!xqc_scheduler_get_pair(conn, po, check, reinject, &pair)) {
        return xqc_minrtt_scheduler_cb.xqc_scheduler_get_path(
            NULL, conn, po, check, reinject, blocked);
    }

    xqc_musher_t *mu = scheduler;
    xqc_musher_update(mu, conn, &pair);
    double   bytes = pair.bytes;
    unsigned want = mu->debt + bytes * mu->ratio >= 0.5 * bytes;
    mu->preferred = pair.path[want]->path_id;
    xqc_path_ctx_t *path = xqc_scheduler_choose(&pair, want, 0, blocked);
    if (path) {
        double limit = 100. * conn->pkt_out_size;
        mu->debt += bytes * (mu->ratio - (path == pair.path[1]));
        mu->debt = xqc_max(-limit, xqc_min(limit, mu->debt));
    }
    return path;
}

const xqc_scheduler_callback_t xqc_musher_scheduler_cb = {
    .xqc_scheduler_size = xqc_musher_scheduler_size,
    .xqc_scheduler_init = xqc_musher_scheduler_init,
    .xqc_scheduler_get_path = xqc_musher_get_path,
};
