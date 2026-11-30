#include <arpa/inet.h>
#include <stdio.h>
#include <unistd.h>

#include "arp_table.h"

static void print_usage(const char *program_name)
{
    fprintf(stderr, "Usage: %s -g <gateway_ip>\n", program_name);
    fprintf(stderr, "  -g <ip>   default gateway IP (required, do not trust the ARP cache)\n");
    fprintf(stderr, "  -h        show this help\n");
}

int main(int argc, char **argv)
{
    struct in_addr gateway_address;
    int gateway_was_given = 0;
    int option;

    while ((option = getopt(argc, argv, "g:h")) != -1)
    {
        switch (option)
        {
        case 'g':
            if (inet_pton(AF_INET, optarg, &gateway_address) != 1)
            {
                fprintf(stderr, "Error: invalid gateway IP: %s\n", optarg);
                return 1;
            }
            gateway_was_given = 1;
            break;
        case 'h':
            print_usage(argv[0]);
            return 0;
        default:
            print_usage(argv[0]);
            return 1;
        }
    }

    if (optind < argc)
    {
        fprintf(stderr, "Error: unexpected argument: %s\n", argv[optind]);
        print_usage(argv[0]);
        return 1;
    }

    if (!gateway_was_given)
    {
        fprintf(stderr, "Error: the gateway IP is required (-g)\n");
        print_usage(argv[0]);
        return 1;
    }

    char gateway_ip_text[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &gateway_address, gateway_ip_text, sizeof(gateway_ip_text));
    printf("[*] Gateway: %s\n", gateway_ip_text);

    static struct arp_table arp_table;
    if (load_arp_table(&arp_table, ARP_TABLE_PATH, gateway_address) != 0)
    {
        fprintf(stderr, "Error: could not load the ARP table\n");
        return 1;
    }
    print_arp_table(&arp_table);

    return 0;
}
