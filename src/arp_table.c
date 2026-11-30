#include "arp_table.h"

#include "alert.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#define ARP_FLAG_COMPLETE 0x2
#define MAX_LINE_LENGTH   256

int parse_mac_address(const char *mac_text, uint8_t mac_address[MAC_ADDRESS_LENGTH])
{
    unsigned int bytes[MAC_ADDRESS_LENGTH];
    char extra_character;

    if (strlen(mac_text) != 17)
    {
        return -1;
    }

    int fields_read = sscanf(mac_text, "%2x:%2x:%2x:%2x:%2x:%2x%c",
                             &bytes[0], &bytes[1], &bytes[2],
                             &bytes[3], &bytes[4], &bytes[5], &extra_character);
    if (fields_read != MAC_ADDRESS_LENGTH)
    {
        return -1;
    }

    for (int i = 0; i < MAC_ADDRESS_LENGTH; i++)
    {
        mac_address[i] = (uint8_t)bytes[i];
    }
    return 0;
}

static int parse_arp_line(const char *line, struct arp_entry *entry)
{
    memset(entry, 0, sizeof(*entry));

    char ip_text[16];
    char mac_text[18];
    char interface_text[INTERFACE_NAME_LENGTH];
    unsigned int hardware_type;
    unsigned int flags;

    int fields_read = sscanf(line, "%15s %x %x %17s %*s %15s",
                             ip_text, &hardware_type, &flags, mac_text, interface_text);
    if (fields_read != 5)
    {
        return -1;
    }

    if ((flags & ARP_FLAG_COMPLETE) == 0)
    {
        return -1;
    }

    if (inet_pton(AF_INET, ip_text, &entry->ip_address) != 1)
    {
        return -1;
    }

    if (parse_mac_address(mac_text, entry->mac_address) != 0)
    {
        return -1;
    }

    snprintf(entry->interface_name, sizeof(entry->interface_name), "%s", interface_text);
    entry->flags = flags;
    entry->is_gateway = 0;
    return 0;
}

int load_arp_table(struct arp_table *table, const char *file_path, struct in_addr gateway_address)
{
    FILE *arp_file = fopen(file_path, "r");
    if (arp_file == NULL)
    {
        perror(file_path);
        return -1;
    }

    char line[MAX_LINE_LENGTH];
    int is_header_line = 1;

    table->entry_count = 0;

    while (fgets(line, sizeof(line), arp_file) != NULL)
    {
        if (strchr(line, '\n') == NULL && !feof(arp_file))
        {
            int character;
            while ((character = fgetc(arp_file)) != '\n' && character != EOF)
            {
            }
            continue;
        }

        if (is_header_line)
        {
            is_header_line = 0;
            continue;
        }

        if (table->entry_count >= MAX_ARP_ENTRIES)
        {
            fprintf(stderr, "Warning: ARP table full, ignoring the remaining entries\n");
            break;
        }

        struct arp_entry *entry = &table->entries[table->entry_count];
        if (parse_arp_line(line, entry) != 0)
        {
            continue;
        }

        if (entry->ip_address.s_addr == gateway_address.s_addr)
        {
            entry->is_gateway = 1;
        }
        table->entry_count++;
    }

    fclose(arp_file);
    return 0;
}

void print_arp_table(const struct arp_table *table)
{
    int gateway_found = 0;

    print_alert(ALERT_STATUS, "ARP table (%d entries):", table->entry_count);
    printf("    %-16s %-18s %-10s %s\n", "IP address", "MAC address", "Interface", "Flags");

    for (int i = 0; i < table->entry_count; i++)
    {
        const struct arp_entry *entry = &table->entries[i];
        const uint8_t *mac = entry->mac_address;
        char ip_text[INET_ADDRSTRLEN];
        char mac_text[18];

        inet_ntop(AF_INET, &entry->ip_address, ip_text, sizeof(ip_text));
        snprintf(mac_text, sizeof(mac_text), "%02x:%02x:%02x:%02x:%02x:%02x",
                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

        printf("    %-16s %-18s %-10s 0x%-4x%s\n", ip_text, mac_text, entry->interface_name,
               entry->flags, entry->is_gateway ? " <- gateway" : "");

        if (entry->is_gateway)
        {
            gateway_found = 1;
        }
    }

    if (!gateway_found)
    {
        print_alert(ALERT_INFO, "The gateway is not in the ARP table yet");
    }
}

struct arp_entry *find_arp_entry(struct arp_table *table, struct in_addr ip_address)
{
    for (int i = 0; i < table->entry_count; i++)
    {
        if (table->entries[i].ip_address.s_addr == ip_address.s_addr)
        {
            return &table->entries[i];
        }
    }
    return NULL;
}

struct arp_entry *add_arp_entry(struct arp_table *table, struct in_addr ip_address,
                                const uint8_t mac_address[MAC_ADDRESS_LENGTH],
                                const char *interface_name, int is_gateway)
{
    if (table->entry_count >= MAX_ARP_ENTRIES)
    {
        return NULL;
    }

    struct arp_entry *entry = &table->entries[table->entry_count];

    memset(entry, 0, sizeof(*entry));
    entry->ip_address = ip_address;
    memcpy(entry->mac_address, mac_address, MAC_ADDRESS_LENGTH);
    snprintf(entry->interface_name, sizeof(entry->interface_name), "%s", interface_name);
    entry->flags = ARP_FLAG_COMPLETE;
    entry->is_gateway = is_gateway;

    table->entry_count++;
    return entry;
}
