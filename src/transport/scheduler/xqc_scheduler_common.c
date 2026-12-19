#include "src/transport/scheduler/xqc_scheduler_common.h"
#include "src/transport/xqc_multipath.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_send_ctl.h"

xqc_bool_t
xqc_scheduler_check_path_can_send(xqc_path_ctx_t *path, xqc_packet_out_t *packet_out, int check_cwnd)
{
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    uint32_t schedule_bytes = path->path_schedule_bytes;

    /* normal packets in send list will be blocked by cc */
    if (check_cwnd && (!xqc_send_packet_cwnd_allows(send_ctl, packet_out, schedule_bytes, 0)))
    {
        xqc_log(send_ctl->ctl_conn->log, XQC_LOG_DEBUG, "|path:%ui|blocked by cwnd|", path->path_id);
        return XQC_FALSE;
    }

    return XQC_TRUE;
}

/*
 * Only new payload participates. Probes and recovery must make progress
 * independently of a policy wait on the normal send queue.
 */
xqc_bool_t
xqc_scheduler_get_pair(xqc_connection_t *conn, xqc_packet_out_t *po,
                       int check_cwnd, int reinject, xqc_scheduler_pair_t *pair)
{
    xqc_list_head_t *pos;
    unsigned         count = 0;

    if (!check_cwnd || reinject || po->po_origin
        || (po->po_flag & (XQC_POF_LOST | XQC_POF_RESEND)))
    {
        return XQC_FALSE;
    }
    pair->bytes = 0;
    for (unsigned i = 0; i < po->po_stream_frames_idx; i++) {
        pair->bytes += po->po_stream_frames[i].ps_length;
    }
    if (!pair->bytes) {
        return XQC_FALSE;
    }

    xqc_list_for_each(pos, &conn->conn_paths_list)
    {
        xqc_path_ctx_t *path = xqc_list_entry(pos, xqc_path_ctx_t, path_list);
        if (path->path_state != XQC_PATH_STATE_ACTIVE
            || path->app_path_status == XQC_APP_PATH_STATUS_FROZEN)
        {
            continue;
        }
        if (count == 2) {
            return XQC_FALSE;
        }
        pair->path[count++] = path;
    }
    if (count != 2) {
        return XQC_FALSE;
    }

    /* Index 1 is the primary (lower path ID), even after an RTT reversal. */
    if (pair->path[0]->path_id < pair->path[1]->path_id) {
        xqc_path_ctx_t *tmp = pair->path[1];
        pair->path[1] = pair->path[0];
        pair->path[0] = tmp;
    }
    for (unsigned i = 0; i < 2; i++) {
        pair->open[i]
            = xqc_scheduler_check_path_can_send(pair->path[i], po, check_cwnd);
    }
    pair->fast = xqc_send_ctl_get_srtt(pair->path[1]->path_send_ctl)
                 <= xqc_send_ctl_get_srtt(pair->path[0]->path_send_ctl);
    return 1;
}

xqc_scheduler_window_t
xqc_scheduler_window(xqc_path_ctx_t *path)
{
    xqc_send_ctl_t        *ctl = path->path_send_ctl;
    xqc_scheduler_window_t window;
    window.cwnd = ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(ctl->ctl_cong);
    window.flight
        = (double)ctl->ctl_bytes_in_flight + path->path_schedule_bytes;
    return window;
}

xqc_path_ctx_t *
xqc_scheduler_choose(const xqc_scheduler_pair_t *pair, unsigned preferred,
                     xqc_bool_t wait, xqc_bool_t *cc_blocked)
{
    unsigned   i = pair->open[preferred] ? preferred : !preferred;
    xqc_bool_t blocked = wait || !pair->open[i];
    if (cc_blocked) {
        *cc_blocked = blocked;
    }
    return blocked ? NULL : pair->path[i];
}
