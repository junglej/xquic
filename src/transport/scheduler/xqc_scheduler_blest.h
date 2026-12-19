#ifndef XQC_SCHEDULER_BLEST_H_INCLUDED
#define XQC_SCHEDULER_BLEST_H_INCLUDED

#include <xquic/xquic.h>

extern const xqc_scheduler_callback_t xqc_blest_scheduler_cb;
uint64_t xqc_blest_send_window(const xqc_connection_t *conn);
double xqc_blest_scheduler_lambda(const void *scheduler);

#endif
