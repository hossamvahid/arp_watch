#include "detector.h"

#include "alert.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

static int same_mac(const uint8_t first[MAC_ADDRESS_LENGTH], const uint8_t second[MAC_ADDRESS_LENGTH])
{
    return memcmp(first, second, MAC_ADDRESS_LENGTH) == 0;
}

static int is_arp_probe(const struct arp_message *message)
{
    return message->sender_ip.s_addr == 0;
}

static void check_ethernet_mismatch(const struct arp_message *message, const char *sender_ip_text)
{
    if (same_mac(message->ethernet_source_mac, message->sender_mac))
    {
        return;
    }

    char ethernet_mac_text[MAC_TEXT_LENGTH];
    char sender_mac_text[MAC_TEXT_LENGTH];

    format_mac_address(message->ethernet_source_mac, ethernet_mac_text);
    format_mac_address(message->sender_mac, sender_mac_text);
    print_alert(ALERT_WARNING, "R5: Ethernet source %s differs from ARP sender %s (%s)",
           ethernet_mac_text, sender_mac_text, sender_ip_text);
}

static void check_gateway_baseline(const struct detector *detector, const char *gateway_ip_text,
                                   const uint8_t seen_mac[MAC_ADDRESS_LENGTH])
{
    if (!detector->has_trusted_gateway_mac || same_mac(seen_mac, detector->trusted_gateway_mac))
    {
        return;
    }

    char seen_mac_text[MAC_TEXT_LENGTH];
    char trusted_mac_text[MAC_TEXT_LENGTH];

    format_mac_address(seen_mac, seen_mac_text);
    format_mac_address(detector->trusted_gateway_mac, trusted_mac_text);
    print_alert(ALERT_CRITICAL, "R8: gateway %s is at %s, expected %s",
           gateway_ip_text, seen_mac_text, trusted_mac_text);
}

static void report_mac_change(const struct arp_entry *entry, const char *sender_ip_text,
                              const uint8_t new_mac[MAC_ADDRESS_LENGTH])
{
    char old_mac_text[MAC_TEXT_LENGTH];
    char new_mac_text[MAC_TEXT_LENGTH];

    format_mac_address(entry->mac_address, old_mac_text);
    format_mac_address(new_mac, new_mac_text);

    if (entry->is_gateway)
    {
        print_alert(ALERT_CRITICAL, "R1: gateway %s changed MAC %s -> %s",
               sender_ip_text, old_mac_text, new_mac_text);
    }
    else
    {
        print_alert(ALERT_WARNING, "R1: %s changed MAC %s -> %s", sender_ip_text, old_mac_text, new_mac_text);
    }
}

static void check_flip_flop(const struct arp_entry *entry, const char *sender_ip_text,
                            const uint8_t new_mac[MAC_ADDRESS_LENGTH], time_t packet_time)
{
    if (!entry->has_previous_mac || !same_mac(new_mac, entry->previous_mac_address))
    {
        return;
    }

    double seconds_since_change = difftime(packet_time, entry->last_change_time);
    if (seconds_since_change > FLIP_FLOP_WINDOW_SECONDS)
    {
        return;
    }

    char current_mac_text[MAC_TEXT_LENGTH];
    char new_mac_text[MAC_TEXT_LENGTH];

    format_mac_address(entry->mac_address, current_mac_text);
    format_mac_address(new_mac, new_mac_text);
    print_alert(ALERT_WARNING, "R2: flip-flop for %s: %s <-> %s (%.0f s since last change)",
           sender_ip_text, current_mac_text, new_mac_text, seconds_since_change);
}

static void remember_mac_change(struct arp_entry *entry, const uint8_t new_mac[MAC_ADDRESS_LENGTH],
                                time_t packet_time)
{
    memcpy(entry->previous_mac_address, entry->mac_address, MAC_ADDRESS_LENGTH);
    entry->has_previous_mac = 1;
    memcpy(entry->mac_address, new_mac, MAC_ADDRESS_LENGTH);
    entry->last_change_time = packet_time;
    entry->mac_change_count++;
}

void check_gateway_at_startup(struct detector *detector)
{
    struct arp_entry *gateway_entry = find_arp_entry(detector->table, detector->gateway_address);
    if (gateway_entry == NULL)
    {
        return;
    }

    char gateway_ip_text[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &detector->gateway_address, gateway_ip_text, sizeof(gateway_ip_text));
    check_gateway_baseline(detector, gateway_ip_text, gateway_entry->mac_address);
}

enum host_status process_arp(struct detector *detector, const struct arp_message *message,
                             time_t packet_time)
{
    char sender_ip_text[INET_ADDRSTRLEN];
    char sender_mac_text[MAC_TEXT_LENGTH];

    inet_ntop(AF_INET, &message->sender_ip, sender_ip_text, sizeof(sender_ip_text));
    format_mac_address(message->sender_mac, sender_mac_text);

    if (is_arp_probe(message))
    {
        print_alert(ALERT_INFO, "ARP probe from %s ignored", sender_mac_text);
        return HOST_SKIPPED;
    }

    check_ethernet_mismatch(message, sender_ip_text);

    int is_gateway = message->sender_ip.s_addr == detector->gateway_address.s_addr;
    if (is_gateway)
    {
        check_gateway_baseline(detector, sender_ip_text, message->sender_mac);
    }

    struct arp_entry *entry = find_arp_entry(detector->table, message->sender_ip);

    if (entry == NULL)
    {
        entry = add_arp_entry(detector->table, message->sender_ip, message->sender_mac,
                              detector->interface_name, is_gateway);
        if (entry == NULL)
        {
            print_alert(ALERT_IGNORED, "ARP table full, %s not added", sender_ip_text);
        }
        else
        {
            entry->last_change_time = packet_time;
            print_alert(ALERT_INFO, "New host: %s -> %s%s", sender_ip_text, sender_mac_text,
                   is_gateway ? " (gateway)" : "");
        }
        return HOST_NEW;
    }

    if (same_mac(entry->mac_address, message->sender_mac))
    {
        return HOST_SAME;
    }

    report_mac_change(entry, sender_ip_text, message->sender_mac);
    check_flip_flop(entry, sender_ip_text, message->sender_mac, packet_time);
    remember_mac_change(entry, message->sender_mac, packet_time);
    return HOST_DIFFERENT;
}
