#include "alert.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define COLOR_RESET    "\033[0m"
#define COLOR_CYAN     "\033[36m"
#define COLOR_GREEN    "\033[32m"
#define COLOR_YELLOW   "\033[33m"
#define COLOR_BOLD_RED "\033[1;31m"
#define COLOR_GRAY     "\033[90m"

static int colors_enabled = 0;

void init_alerts(void)
{
    colors_enabled = isatty(STDOUT_FILENO) && getenv("NO_COLOR") == NULL;
}

static const char *alert_prefix(enum alert_level level)
{
    switch (level)
    {
    case ALERT_STATUS:   return "[*]";
    case ALERT_INFO:     return "[i]";
    case ALERT_WARNING:  return "[!]";
    case ALERT_CRITICAL: return "[!!!]";
    case ALERT_IGNORED:  return "[-]";
    }
    return "[?]";
}

static const char *alert_color(enum alert_level level)
{
    switch (level)
    {
    case ALERT_STATUS:   return COLOR_CYAN;
    case ALERT_INFO:     return COLOR_GREEN;
    case ALERT_WARNING:  return COLOR_YELLOW;
    case ALERT_CRITICAL: return COLOR_BOLD_RED;
    case ALERT_IGNORED:  return COLOR_GRAY;
    }
    return COLOR_RESET;
}

void print_alert(enum alert_level level, const char *format, ...)
{
    va_list arguments;

    if (colors_enabled)
    {
        fputs(alert_color(level), stdout);
    }

    printf("%s ", alert_prefix(level));

    va_start(arguments, format);
    vprintf(format, arguments);
    va_end(arguments);

    if (colors_enabled)
    {
        fputs(COLOR_RESET, stdout);
    }

    putchar('\n');
    fflush(stdout);
}
