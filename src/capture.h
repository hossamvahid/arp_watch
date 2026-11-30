#ifndef CAPTURE_H
#define CAPTURE_H

#include <pcap.h>

#define CAPTURE_SNAPSHOT_LENGTH 128
#define CAPTURE_TIMEOUT_MS      1000
#define CAPTURE_FILTER          "arp"

pcap_t *open_capture(const char *interface_name);

void close_capture(pcap_t *capture);

#endif
