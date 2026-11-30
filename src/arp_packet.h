#ifndef ARP_PACKET_H
#define ARP_PACKET_H

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>

#include "arp_table.h"

#define ETHERNET_HEADER_LENGTH 14
#define ARP_PACKET_LENGTH      28
#define ETHERTYPE_ARP_VALUE    0x0806
#define ETHERTYPE_IPV4_VALUE   0x0800
#define ARP_HARDWARE_ETHERNET  1
#define ARP_OPERATION_REQUEST  1
#define ARP_OPERATION_REPLY    2
#define MAC_TEXT_LENGTH        18

struct arp_message
{
    uint16_t operation;
    uint8_t ethernet_source_mac[MAC_ADDRESS_LENGTH];
    uint8_t sender_mac[MAC_ADDRESS_LENGTH];
    struct in_addr sender_ip;
    uint8_t target_mac[MAC_ADDRESS_LENGTH];
    struct in_addr target_ip;
};

int is_valid_arp_packet(const uint8_t *packet, size_t captured_length);

int extract_arp_message(const uint8_t *packet, size_t captured_length, struct arp_message *message);

void format_mac_address(const uint8_t mac_address[MAC_ADDRESS_LENGTH], char mac_text[MAC_TEXT_LENGTH]);

#endif
