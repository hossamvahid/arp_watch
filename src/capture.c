#include "capture.h"

#include <stdio.h>

static int apply_arp_filter(pcap_t *capture)
{
    struct bpf_program filter_program;

    if (pcap_compile(capture, &filter_program, CAPTURE_FILTER, 1, PCAP_NETMASK_UNKNOWN) != 0)
    {
        fprintf(stderr, "Error: cannot compile filter \"%s\": %s\n", CAPTURE_FILTER,
                pcap_geterr(capture));
        return -1;
    }

    int result = pcap_setfilter(capture, &filter_program);
    pcap_freecode(&filter_program);

    if (result != 0)
    {
        fprintf(stderr, "Error: cannot set filter \"%s\": %s\n", CAPTURE_FILTER,
                pcap_geterr(capture));
        return -1;
    }
    return 0;
}

pcap_t *open_capture(const char *interface_name)
{
    char error_message[PCAP_ERRBUF_SIZE];

    pcap_t *capture = pcap_open_live(interface_name, CAPTURE_SNAPSHOT_LENGTH, 1,
                                     CAPTURE_TIMEOUT_MS, error_message);
    if (capture == NULL)
    {
        fprintf(stderr, "Error: cannot open %s: %s\n", interface_name, error_message);
        return NULL;
    }

    if (pcap_datalink(capture) != DLT_EN10MB)
    {
        fprintf(stderr, "Error: %s is not an Ethernet interface\n", interface_name);
        pcap_close(capture);
        return NULL;
    }

    if (apply_arp_filter(capture) != 0)
    {
        pcap_close(capture);
        return NULL;
    }

    return capture;
}

void close_capture(pcap_t *capture)
{
    if (capture != NULL)
    {
        pcap_close(capture);
    }
}
