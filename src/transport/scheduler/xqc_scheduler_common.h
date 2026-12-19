#ifndef _XQC_SCHEDULER_COMMON_H_INCLUDED_
#define _XQC_SCHEDULER_COMMON_H_INCLUDED_

#include <xquic/xquic.h>
#include <xquic/xquic_typedef.h>

xqc_bool_t xqc_scheduler_check_path_can_send(xqc_path_ctx_t *path, xqc_packet_out_t *packet_out, int check_cwnd);

typedef struct {
    xqc_path_ctx_t *path[2];
    xqc_bool_t      open[2];
    unsigned        fast;
    uint64_t        bytes;
} xqc_scheduler_pair_t;

typedef struct {
    double cwnd;
    double flight;
} xqc_scheduler_window_t;

xqc_bool_t xqc_scheduler_get_pair(xqc_connection_t *conn, xqc_packet_out_t *po,
                                  int check_cwnd, int reinject,
                                  xqc_scheduler_pair_t *pair);
xqc_scheduler_window_t xqc_scheduler_window(xqc_path_ctx_t *path);
xqc_path_ctx_t        *xqc_scheduler_choose(const xqc_scheduler_pair_t *pair,
                                            unsigned preferred, xqc_bool_t wait,
                                            xqc_bool_t *cc_blocked);

#endif
