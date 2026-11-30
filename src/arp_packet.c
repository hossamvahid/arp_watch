#include "arp_packet.h"

#include <stdio.h>
#include <string.h>

static uint16_t read_big_endian_16(const uint8_t *bytes)
{
    return (uint16_t)((bytes[0] << 8) | bytes[1]);
}

int is_valid_arp_packet(const uint8_t *packet, size_t captured_length)
{
    if (packet == NULL || captured_length < ETHERNET_HEADER_LENGTH + ARP_PACKET_LENGTH)
    {
        return 0;
    }

    if (read_big_endian_16(packet + 12) != ETHERTYPE_ARP_VALUE)
    {
        return 0;
    }

    const uint8_t *arp_header = packet + ETHERNET_HEADER_LENGTH;
    uint16_t hardware_type = read_big_endian_16(arp_header);
    uint16_t protocol_type = read_big_endian_16(arp_header + 2);
    uint8_t hardware_length = arp_header[4];
    uint8_t protocol_length = arp_header[5];
    uint16_t operation = read_big_endian_16(arp_header + 6);

    if (hardware_type != ARP_HARDWARE_ETHERNET || protocol_type != ETHERTYPE_IPV4_VALUE)
    {
        return 0;
    }

    if (hardware_length != 6 || protocol_length != 4)
    {
        return 0;
    }

    if (operation != ARP_OPERATION_REQUEST && operation != ARP_OPERATION_REPLY)
    {
        return 0;
    }

    return 1;
}

int extract_arp_message(const uint8_t *packet, size_t captured_length, struct arp_message *message)
{
    if (!is_valid_arp_packet(packet, captured_length))
    {
        return -1;
    }

    const uint8_t *arp_header = packet + ETHERNET_HEADER_LENGTH;

    message->operation = read_big_endian_16(arp_header + 6);
    memcpy(message->ethernet_source_mac, packet + 6, MAC_ADDRESS_LENGTH);
    memcpy(message->sender_mac, arp_header + 8, MAC_ADDRESS_LENGTH);
    memcpy(&message->sender_ip, arp_header + 14, 4);
    memcpy(message->target_mac, arp_header + 18, MAC_ADDRESS_LENGTH);
    memcpy(&message->target_ip, arp_header + 24, 4);
    return 0;
}

void format_mac_address(const uint8_t mac_address[MAC_ADDRESS_LENGTH], char mac_text[MAC_TEXT_LENGTH])
{
    snprintf(mac_text, MAC_TEXT_LENGTH, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac_address[0], mac_address[1], mac_address[2],
             mac_address[3], mac_address[4], mac_address[5]);
}
