#ifndef DETECTOR_H
#define DETECTOR_H

#include <netinet/in.h>
#include <time.h>

#include "arp_packet.h"
#include "arp_table.h"

#define FLIP_FLOP_WINDOW_SECONDS 60

enum host_status
{
    HOST_SKIPPED,
    HOST_NEW,
    HOST_SAME,
    HOST_DIFFERENT
};

struct detector
{
    struct arp_table *table;
    struct in_addr gateway_address;
    const char *interface_name;
    int has_trusted_gateway_mac;
    uint8_t trusted_gateway_mac[MAC_ADDRESS_LENGTH];
};

void check_gateway_at_startup(struct detector *detector);

enum host_status process_arp(struct detector *detector, const struct arp_message *message,
                             time_t packet_time);

#endif
