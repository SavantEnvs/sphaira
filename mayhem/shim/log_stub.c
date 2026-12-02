// log.hpp declares sphaira's on-console logger (file / nxlink). The host build has neither, so the
// fuzz and test binaries link these no-op definitions instead of sphaira/source/log.cpp.
#include <stdarg.h>
#include <stdbool.h>

void log_write(const char* s, ...) { (void)s; }
void log_write_arg(const char* s, va_list* v) { (void)s; (void)v; }
bool log_is_init(void) { return false; }
