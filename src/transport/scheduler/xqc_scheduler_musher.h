#ifndef XQC_SCHEDULER_MUSHER_H_INCLUDED
#define XQC_SCHEDULER_MUSHER_H_INCLUDED

#include <xquic/xquic.h>

extern const xqc_scheduler_callback_t xqc_musher_scheduler_cb;
double   xqc_musher_scheduler_ratio(const void *scheduler);
uint64_t xqc_musher_scheduler_preferred(const void *scheduler);

#endif
