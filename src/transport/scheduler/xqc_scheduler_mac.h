#ifndef XQC_SCHEDULER_MAC_H_INCLUDED
#define XQC_SCHEDULER_MAC_H_INCLUDED

#include <xquic/xquic.h>

/* Shared by dispatch and the observer to keep queue units identical. */
double xqc_mac_eta_us(const xqc_path_mac_info_t *info, uint64_t srtt);

#endif
