#include <stdio.h>
#include <stdlib.h>
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/scheduler/xqc_scheduler_blest.h"
#include "src/transport/scheduler/xqc_scheduler_mac.h"
#include "src/transport/scheduler/xqc_scheduler_musher.h"

static xqc_connection_t         conn;
static xqc_send_queue_t         queue;
static xqc_path_ctx_t           paths[2];
static xqc_send_ctl_t           ctl[2];
static xqc_packet_out_t         packet;
static xqc_cong_ctrl_callback_t cc;
static xqc_log_t                log_state;
static uint64_t                 cwnd[2];
static xqc_usec_t               now;

static xqc_usec_t test_clock(void);
static uint64_t   test_cwnd(void *arg);
static void       setup(const xqc_scheduler_callback_t *cb);
static void       expect_path(int id);
static int        test_provider(const xqc_path_ctx_t *path, void *ctx,
                                xqc_path_mac_info_t *out);
static void       test_mac_rtt(void);
static void       test_mac_eta(void);
static void       test_mac_wait(void);
static void       test_mac_exemptions(void);
static void       test_ecf(void);
static void       test_blest(void);
static void       test_blest_window(void);
static void       test_blest_acks(void);
static void       test_musher(void);
static void       deliver(unsigned ms, double rate, double share);

static xqc_usec_t
test_clock(void)
{
    return now;
}

static uint64_t
test_cwnd(void *arg)
{
    return *(uint64_t *)arg;
}

static void
setup(const xqc_scheduler_callback_t *cb)
{
    free(conn.scheduler);
    memset(&conn, 0, sizeof(conn));
    memset(&queue, 0, sizeof(queue));
    memset(paths, 0, sizeof(paths));
    memset(ctl, 0, sizeof(ctl));
    conn.log = &log_state;
    conn.conn_send_queue = &queue;
    queue.sndq_conn = &conn;
    conn.pkt_out_size = 1000 - XQC_ACK_SPACE;
    conn.conn_settings.scheduler_callback = *cb;
    conn.scheduler_callback = &conn.conn_settings.scheduler_callback;
    conn.scheduler = calloc(1, cb->xqc_scheduler_size());
    if (!conn.scheduler) {
        abort();
    }
    cb->xqc_scheduler_init(conn.scheduler, conn.log, NULL);
    xqc_init_list_head(&conn.conn_paths_list);
    cc.xqc_cong_ctl_get_cwnd = test_cwnd;
    for (unsigned i = 0; i < 2; i++) {
        paths[i].path_id = i;
        paths[i].parent_conn = &conn;
        paths[i].path_state = XQC_PATH_STATE_ACTIVE;
        paths[i].app_path_status = XQC_APP_PATH_STATUS_AVAILABLE;
        paths[i].path_send_ctl = &ctl[i];
        ctl[i].ctl_conn = &conn;
        ctl[i].ctl_path = &paths[i];
        ctl[i].ctl_cong_callback = &cc;
        ctl[i].ctl_cong = &cwnd[i];
        ctl[i].ctl_srtt = i ? 40000 : 10000;
        cwnd[i] = 100000;
        xqc_list_add_tail(&paths[i].path_list, &conn.conn_paths_list);
    }
    packet.po_frame_types = XQC_FRAME_BIT_STREAM;
    packet.po_used_size = 950;
    packet.po_stream_frames_idx = 1;
    packet.po_stream_frames[0].ps_length = 900;
}

static void
expect_path(int id)
{
    xqc_bool_t      blocked = id >= 0;
    xqc_path_ctx_t *path = conn.scheduler_callback->xqc_scheduler_get_path(
        conn.scheduler, &conn, &packet, 1, 0, &blocked);
    if (path != (id < 0 ? NULL : &paths[id]) || blocked != (id < 0)) {
        fprintf(stderr, "expected path %d, got %d, blocked %d\n", id,
                path ? (int)path->path_id : -1, (int)blocked);
        abort();
    }
}

static void
test_ecf(void)
{
    setup(&xqc_ecf_scheduler_cb);
    ctl[0].ctl_bytes_in_flight = cwnd[0];
    queue.sndq_packets_used = 49;
    expect_path(1);
    queue.sndq_packets_used = 50;
    expect_path(-1);
    now += 250000;
    queue.sndq_packets_used = 350;
    expect_path(-1);
    ctl[1].ctl_bytes_in_flight = cwnd[1];
    expect_path(-1);
    ctl[1].ctl_bytes_in_flight = 0;
    expect_path(-1);
    queue.sndq_packets_used = 400;
    expect_path(1);
    queue.sndq_packets_used = 300;
    expect_path(1);
    ctl[1].ctl_rttvar = 5000;
    expect_path(-1);
    ctl[0].ctl_bytes_in_flight = 0;
    expect_path(0);
    ctl[0].ctl_bytes_in_flight = cwnd[0];
    ctl[1].ctl_rttvar = 0;
    expect_path(1);
    ctl[0].ctl_rttvar = 5000;
    expect_path(-1);
    paths[0].app_path_status = XQC_APP_PATH_STATUS_FROZEN;
    expect_path(1);
    puts("PASS ECF boundaries, RTT variance, dual stall, 250 ms, reopen");
}

static void
test_blest(void)
{
    setup(&xqc_blest_scheduler_cb);
    conn.pkt_out_size = 1000;
    cwnd[0] = 10000;
    ctl[0].ctl_bytes_in_flight = cwnd[0];
    ctl[1].ctl_srtt = 30000;
    ctl[1].ctl_bytes_in_flight = 4000;
    paths[1].path_schedule_bytes = 1000;
    conn.conn_flow_ctl.fc_data_sent = 1000000;
    conn.conn_flow_ctl.fc_data_acked = 1000000;
    conn.conn_flow_ctl.fc_max_data_can_send = 1039000;
    expect_path(1);
    conn.conn_flow_ctl.fc_max_data_can_send--;
    expect_path(-1);
    now += 300000;
    expect_path(-1);
    conn.conn_flow_ctl.fc_max_data_can_send = 1;
    expect_path(-1);
    conn.conn_flow_ctl.fc_max_data_can_send = 1039000;
    xqc_blest_scheduler_on_hol(&conn, 1);
    expect_path(-1);
    for (int i = 0; i < 50; i++) {
        xqc_blest_scheduler_on_hol(&conn, 1);
    }
    if (xqc_blest_scheduler_lambda(conn.scheduler) != 1.2) {
        abort();
    }
    for (int i = 0; i < 50; i++) {
        xqc_blest_scheduler_on_hol(&conn, 0);
    }
    if (xqc_blest_scheduler_lambda(conn.scheduler) != 1.) {
        abort();
    }
    expect_path(1);
    conn.conn_flow_ctl.fc_max_data_can_send = 1000000;
    ctl[1].ctl_srtt = ctl[0].ctl_srtt;
    expect_path(1);
    ctl[1].ctl_srtt = 30000;
    ctl[0].ctl_bytes_in_flight = 0;
    expect_path(0);
    puts("PASS BLEST MAX_DATA saturation, strict threshold, 300 ms, lambda");
}

static void
test_blest_window(void)
{
    setup(&xqc_blest_scheduler_cb);
    conn.pkt_out_size = 1400;
    cwnd[0] = 224 * 1024;
    cwnd[1] = 3 << 20;
    ctl[0].ctl_bytes_in_flight = cwnd[0];
    ctl[1].ctl_bytes_in_flight = 2 << 20;
    conn.conn_flow_ctl.fc_data_acked = 1ULL << 33;
    conn.conn_flow_ctl.fc_max_data_can_send = (1ULL << 33) + (4 << 20);
    conn.conn_flow_ctl.fc_data_sent
        = conn.conn_flow_ctl.fc_max_data_can_send - 800;
    if (xqc_blest_send_window(&conn) != 4 << 20) {
        abort();
    }
    ctl[1].ctl_srtt = 15000;
    expect_path(1);
    ctl[1].ctl_srtt = 22000;
    expect_path(1);
    ctl[1].ctl_srtt = 120000;
    expect_path(-1);
    now += 300000;
    expect_path(-1);
    ctl[1].ctl_srtt = 15000;
    conn.conn_flow_ctl.fc_data_acked += 2 << 20;
    expect_path(-1);
    conn.conn_flow_ctl.fc_max_data_can_send = 0;
    if (xqc_blest_send_window(&conn) != 0) {
        abort();
    }
    puts("PASS BLEST 800 B enqueue credit, 4 MiB window, r=1.5/2.2 send,"
         " r=12 wait 300 ms, stalled MAX_DATA");
}

static void
test_blest_acks(void)
{
    setup(&xqc_blest_scheduler_cb);
    conn.conn_flow_ctl.fc_data_sent = 2200;
    for (int i = 0; i < 2; i++) {
        xqc_packet_out_t original = {0};
        original.po_frame_types = XQC_FRAME_BIT_STREAM;
        original.po_stream_frames_idx = 3;
        original.po_stream_frames[0].ps_is_used = 1;
        original.po_stream_frames[0].ps_length = 900;
        original.po_stream_frames[1].ps_is_used = 1;
        original.po_stream_frames[1].ps_length = 200;
        original.po_stream_frames[1].ps_has_fin = 1;
        original.po_stream_frames[2].ps_is_used = 1;
        original.po_stream_frames[2].ps_is_reset = 1;
        original.po_stream_frames[2].ps_length = 33;
        xqc_packet_out_t repair = original;
        xqc_packet_out_t probe = original;
        repair.po_origin = &original;
        probe.po_origin = &original;
        xqc_packet_out_t *first = i ? &original : &repair;
        xqc_packet_out_t *late = i ? &repair : &original;
        xqc_send_ctl_on_packet_acked(&ctl[0], first, now, 1);
        uint64_t expected = 1100 * (i + 1);
        if (conn.conn_flow_ctl.fc_data_acked != expected) {
            abort();
        }
        xqc_send_ctl_on_packet_acked(&ctl[1], late, now, 1);
        xqc_send_ctl_on_packet_acked(&ctl[0], &probe, 0, 0);
        xqc_send_ctl_on_packet_acked(&ctl[0], first, now, 1);
        if (conn.conn_flow_ctl.fc_data_acked != expected) {
            abort();
        }
    }
    puts("PASS BLEST unique STREAM bytes, both ACK orders and indirect ACK");
}

static void
deliver(unsigned ms, double rate, double share)
{
    uint64_t total = llround(rate * ms * 125.);
    uint64_t primary = llround(share * total);
    now += ms * 1000;
    ctl[0].ctl_delivered += primary;
    ctl[1].ctl_delivered += total - primary;
    if (!conn.scheduler_callback->xqc_scheduler_get_path(conn.scheduler, &conn,
                                                         &packet, 1, 0, NULL))
    {
        abort();
    }
}

static void
test_musher(void)
{
    setup(&xqc_musher_scheduler_cb);
    expect_path(0);
    expect_path(1);
    ctl[0].ctl_bytes_in_flight = cwnd[0];
    expect_path(1);
    ctl[0].ctl_bytes_in_flight = 0;
    expect_path(0);
    expect_path(0);
    deliver(100, 1000, 0.4);
    for (int i = 0; i < 3; i++) {
        deliver(100, 500, 0.4);
    }
    deliver(199, 500, 0.45);
    if (fabs(xqc_musher_scheduler_ratio(conn.scheduler) - 0.45) > 1e-9) {
        abort();
    }
    for (int i = 0; i < 18; i++) {
        double r = xqc_musher_scheduler_ratio(conn.scheduler);
        deliver(200, 650 - 600 * fabs(0.65 - r), r);
    }
    if (fabs(xqc_musher_scheduler_ratio(conn.scheduler) - 0.65) > 1e-9) {
        abort();
    }
    unsigned primary = 0;
    for (int i = 0; i < 100; i++) {
        xqc_path_ctx_t *p = conn.scheduler_callback->xqc_scheduler_get_path(
            conn.scheduler, &conn, &packet, 1, 0, NULL);
        primary += p == &paths[0];
    }
    if (primary != 65) {
        abort();
    }
    queue.sndq_packets_used = 200;
    for (int i = 0; i < 3; i++) {
        deliver(100, 650, 0.65);
    }
    if (fabs(xqc_musher_scheduler_ratio(conn.scheduler) - 0.70) > 1e-9) {
        abort();
    }
    ctl[0].ctl_delivered = 0;
    deliver(100, 1, 0);
    deliver(100, 100, 1);
    if (xqc_musher_scheduler_ratio(conn.scheduler) != 1.) {
        abort();
    }
    puts("PASS MuSher debt, asymmetric peak 65/35, backlog, counter reset");
}

static int
test_provider(const xqc_path_ctx_t *path, void *ctx, xqc_path_mac_info_t *out)
{
    xqc_path_mac_info_t *samples = ctx;
    *out = samples[path->path_id];
    out->now_us = now;
    return out->valid >= 0;
}

static void
test_mac_rtt(void)
{
    xqc_path_mac_info_t info[2] = {
        {.valid = 1, .mac_rtt_us = 6000},
        {.valid = 1, .mac_rtt_us = 2000},
    };
    setup(&xqc_mac_rtt_scheduler_cb);
    expect_path(0);
    xqc_mac_scheduler_set_provider(&conn, test_provider, info);
    expect_path(1);
    info[1].mac_rtt_age_us = 5000000;
    expect_path(1);
    ctl[1].ctl_bytes_in_flight = cwnd[1];
    expect_path(0);
    if (xqc_mac_scheduler_preferred(conn.scheduler) != 1) {
        abort();
    }
    ctl[1].ctl_bytes_in_flight = 0;
    info[1].mac_rtt_us = 0;
    expect_path(0);
    info[1].mac_rtt_us = 6000;
    expect_path(0);
    info[1].mac_rtt_us = 1;
    info[0].valid = -1;
    expect_path(0);
    puts("PASS MAC RTT freeze, fallback, tie and pre-admission preference");
}

static void
test_mac_eta(void)
{
    xqc_path_mac_info_t info[2] = {
        {.valid = 1, .rate_mbps = 10, .mac_rtt_min_us = 100},
        {.valid = 1, .rate_mbps = 100, .mac_rtt_min_us = 7000},
    };
    setup(&xqc_mac_eta_scheduler_cb);
    xqc_mac_scheduler_set_provider(&conn, test_provider, info);
    if (xqc_mac_eta_us(&info[0], 0) != 1620
        || xqc_mac_eta_us(&info[1], 0) != 5112)
    {
        abort();
    }
    expect_path(0);
    info[0].q_eff_pkts = 20;
    expect_path(1);
    info[1].rate_mbps = 0;
    expect_path(0);
    info[1].rate_mbps = 100;
    ctl[1].ctl_bytes_in_flight = cwnd[1];
    expect_path(0);
    info[0].q_eff_pkts = UINT32_MAX;
    if (xqc_mac_eta_us(&info[0], 0) < 1.e12) {
        abort();
    }
    puts("PASS MAC ETA inversion, rate fallback, bounds and no wait");
}

static void
test_mac_wait(void)
{
    xqc_path_mac_info_t info[2] = {
        {.valid = 1, .rate_mbps = 8, .mean_pkt_bytes = 1000},
        {.valid = 1, .rate_mbps = 8, .mean_pkt_bytes = 1000},
    };
    setup(&xqc_mac_eta_wait_scheduler_cb);
    xqc_mac_scheduler_set_provider(&conn, test_provider, info);
    ctl[0].ctl_bytes_in_flight = cwnd[0];
    info[1].rate_mbps = 0.5;
    expect_path(1);
    info[1].rate_mbps = 8;
    info[1].q_eff_pkts = 10;
    expect_path(1);
    info[1].q_eff_pkts++;
    info[1].valid = 0;
    expect_path(1);
    info[1].valid = 1;
    now = 0;
    expect_path(-1);
    now = 9999;
    expect_path(-1);
    packet.po_flag = XQC_POF_LOST;
    expect_path(1);
    packet.po_flag = 0;
    now++;
    expect_path(1);
    expect_path(-1);
    ctl[1].ctl_bytes_in_flight = cwnd[1];
    expect_path(-1);
    now += 10000;
    ctl[1].ctl_bytes_in_flight = 0;
    expect_path(-1);
    ctl[0].ctl_bytes_in_flight = 0;
    expect_path(0);
    ctl[0].ctl_bytes_in_flight = cwnd[0];
    now += 10000;
    xqc_mac_scheduler_set_wait_params(&conn, 0, 50);
    expect_path(-1);
    now += 50;
    expect_path(1);
    xqc_mac_scheduler_set_wait_params(&conn, 0, 0);
    expect_path(-1);
    now += 1000000;
    expect_path(-1);
    if (xqc_mac_scheduler_wait_timeouts(conn.scheduler) != 2) {
        abort();
    }
    puts(
        "PASS MAC wait equality, empty, invalid, deadline, dual stall, reopen");
}

static void
test_mac_exemptions(void)
{
    xqc_path_mac_info_t info[2] = {
        {.valid = 1, .mac_rtt_us = 9000},
        {.valid = 1, .mac_rtt_us = 1000},
    };
    setup(&xqc_mac_rtt_scheduler_cb);
    xqc_mac_scheduler_set_provider(&conn, test_provider, info);
    expect_path(1);
    packet.po_flag = XQC_POF_RESEND;
    expect_path(0);
    packet.po_flag = 0;
    packet.po_origin = &packet;
    expect_path(0);
    packet.po_origin = NULL;
    packet.po_stream_frames_idx = 0;
    expect_path(0);
    packet.po_stream_frames_idx = 1;
    packet.po_path_id = 1;
    if (conn.scheduler_callback->xqc_scheduler_get_path(conn.scheduler, &conn,
                                                        &packet, 1, 1, NULL)
        != &paths[0])
    {
        abort();
    }
    paths[1].app_path_status = XQC_APP_PATH_STATUS_FROZEN;
    expect_path(0);
    puts("PASS MAC recovery, control, reinjection and single-path bypass");
}

int
main(void)
{
    xqc_monotonic_timestamp = test_clock;
    test_ecf();
    test_blest();
    test_blest_window();
    test_blest_acks();
    test_musher();
    test_mac_rtt();
    test_mac_eta();
    test_mac_wait();
    test_mac_exemptions();
    free(conn.scheduler);
    return 0;
}
