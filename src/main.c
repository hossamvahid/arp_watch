#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "alert.h"
#include "arp_packet.h"
#include "arp_table.h"
#include "capture.h"
#include "detector.h"

static pcap_t *active_capture = NULL;

static void print_usage(const char *program_name)
{
    fprintf(stderr, "Usage: %s -i <interface> -g <gateway_ip> [-m <gateway_mac>]\n", program_name);
    fprintf(stderr, "  -i <name> network interface to listen on (required)\n");
    fprintf(stderr, "  -g <ip>   default gateway IP (required, do not trust the ARP cache)\n");
    fprintf(stderr, "  -m <mac>  trusted gateway MAC (optional, enables R8)\n");
    fprintf(stderr, "  -h        show this help\n");
}

static void handle_stop_signal(int signal_number)
{
    (void)signal_number;
    if (active_capture != NULL)
    {
        pcap_breakloop(active_capture);
    }
}

static void install_stop_signals(void)
{
    struct sigaction stop_action;

    memset(&stop_action, 0, sizeof(stop_action));
    stop_action.sa_handler = handle_stop_signal;
    sigemptyset(&stop_action.sa_mask);
    sigaction(SIGINT, &stop_action, NULL);
    sigaction(SIGTERM, &stop_action, NULL);
}

static void handle_packet(u_char *user_data, const struct pcap_pkthdr *packet_header,
                          const u_char *packet)
{
    struct detector *detector = (struct detector *)user_data;

    struct arp_message message;
    if (extract_arp_message(packet, packet_header->caplen, &message) != 0)
    {
        print_alert(ALERT_IGNORED, "Invalid ARP packet ignored (%u bytes)", packet_header->caplen);
        return;
    }

    char sender_ip_text[INET_ADDRSTRLEN];
    char target_ip_text[INET_ADDRSTRLEN];
    char sender_mac_text[MAC_TEXT_LENGTH];

    inet_ntop(AF_INET, &message.sender_ip, sender_ip_text, sizeof(sender_ip_text));
    inet_ntop(AF_INET, &message.target_ip, target_ip_text, sizeof(target_ip_text));
    format_mac_address(message.sender_mac, sender_mac_text);

    if (message.operation == ARP_OPERATION_REQUEST)
    {
        print_alert(ALERT_STATUS, "Request: who has %s? tell %s (%s)",
               target_ip_text, sender_ip_text, sender_mac_text);
    }
    else
    {
        print_alert(ALERT_STATUS, "Reply:   %s is at %s", sender_ip_text, sender_mac_text);
    }

    process_arp(detector, &message, packet_header->ts.tv_sec);
}

int main(int argc, char **argv)
{
    struct in_addr gateway_address;
    int gateway_was_given = 0;
    const char *interface_name = NULL;
    uint8_t trusted_gateway_mac[MAC_ADDRESS_LENGTH];
    int trusted_gateway_mac_was_given = 0;
    int option;

    while ((option = getopt(argc, argv, "i:g:m:h")) != -1)
    {
        switch (option)
        {
        case 'i':
            interface_name = optarg;
            break;
        case 'g':
            if (inet_pton(AF_INET, optarg, &gateway_address) != 1)
            {
                fprintf(stderr, "Error: invalid gateway IP: %s\n", optarg);
                return 1;
            }
            gateway_was_given = 1;
            break;
        case 'm':
            if (parse_mac_address(optarg, trusted_gateway_mac) != 0)
            {
                fprintf(stderr, "Error: invalid gateway MAC: %s\n", optarg);
                return 1;
            }
            trusted_gateway_mac_was_given = 1;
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

    if (interface_name == NULL)
    {
        fprintf(stderr, "Error: the interface is required (-i)\n");
        print_usage(argv[0]);
        return 1;
    }

    if (!gateway_was_given)
    {
        fprintf(stderr, "Error: the gateway IP is required (-g)\n");
        print_usage(argv[0]);
        return 1;
    }

    init_alerts();

    char gateway_ip_text[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &gateway_address, gateway_ip_text, sizeof(gateway_ip_text));
    print_alert(ALERT_STATUS, "Gateway: %s", gateway_ip_text);
    if (trusted_gateway_mac_was_given)
    {
        char trusted_mac_text[MAC_TEXT_LENGTH];
        format_mac_address(trusted_gateway_mac, trusted_mac_text);
        print_alert(ALERT_STATUS, "Trusted gateway MAC: %s", trusted_mac_text);
    }

    static struct arp_table arp_table;
    if (load_arp_table(&arp_table, ARP_TABLE_PATH, gateway_address) != 0)
    {
        fprintf(stderr, "Error: could not load the ARP table\n");
        return 1;
    }
    print_arp_table(&arp_table);

    struct detector detector;
    memset(&detector, 0, sizeof(detector));
    detector.table = &arp_table;
    detector.gateway_address = gateway_address;
    detector.interface_name = interface_name;
    if (trusted_gateway_mac_was_given)
    {
        detector.has_trusted_gateway_mac = 1;
        memcpy(detector.trusted_gateway_mac, trusted_gateway_mac, MAC_ADDRESS_LENGTH);
    }
    check_gateway_at_startup(&detector);

    active_capture = open_capture(interface_name);
    if (active_capture == NULL)
    {
        return 1;
    }

    install_stop_signals();
    print_alert(ALERT_STATUS, "Listening for ARP on %s (Ctrl+C to stop)", interface_name);

    int loop_result = pcap_loop(active_capture, -1, handle_packet, (u_char *)&detector);
    if (loop_result == PCAP_ERROR)
    {
        fprintf(stderr, "Error: capture failed: %s\n", pcap_geterr(active_capture));
    }

    close_capture(active_capture);
    active_capture = NULL;
    print_alert(ALERT_STATUS, "Stopped");

    return loop_result == PCAP_ERROR ? 1 : 0;
}
