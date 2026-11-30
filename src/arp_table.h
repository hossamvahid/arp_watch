#ifndef ARP_TABLE_H
#define ARP_TABLE_H

#include <netinet/in.h>
#include <stdint.h>
#include <time.h>

#define MAC_ADDRESS_LENGTH    6
#define INTERFACE_NAME_LENGTH 16
#define MAX_ARP_ENTRIES       256

struct arp_entry
{
    struct in_addr ip_address;
    uint8_t mac_address[MAC_ADDRESS_LENGTH];
    char interface_name[INTERFACE_NAME_LENGTH];
    unsigned int flags;
    int is_gateway;
    uint8_t previous_mac_address[MAC_ADDRESS_LENGTH];
    int has_previous_mac;
    time_t last_change_time;
    unsigned int mac_change_count;
};

struct arp_table
{
    struct arp_entry entries[MAX_ARP_ENTRIES];
    int entry_count;
};

#define ARP_TABLE_PATH "/proc/net/arp"

int load_arp_table(struct arp_table *table, const char *file_path, struct in_addr gateway_address);

int parse_mac_address(const char *mac_text, uint8_t mac_address[MAC_ADDRESS_LENGTH]);

void print_arp_table(const struct arp_table *table);

struct arp_entry *find_arp_entry(struct arp_table *table, struct in_addr ip_address);

struct arp_entry *add_arp_entry(struct arp_table *table, struct in_addr ip_address,
                                const uint8_t mac_address[MAC_ADDRESS_LENGTH],
                                const char *interface_name, int is_gateway);

#endif
