#ifndef ALERT_H
#define ALERT_H

enum alert_level
{
    ALERT_STATUS,
    ALERT_INFO,
    ALERT_WARNING,
    ALERT_CRITICAL,
    ALERT_IGNORED
};

void init_alerts(void);

void print_alert(enum alert_level level, const char *format, ...)
    __attribute__((format(printf, 2, 3)));

#endif
