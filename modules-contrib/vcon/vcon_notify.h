/*
 * vcon module: media completion.  See vcon_notify.c.
 */
#ifndef VCON_NOTIFY_H
#define VCON_NOTIFY_H

#include <stddef.h>
#include "../../str.h"
#include "../../mi/mi.h"

/* Register the httpd receiver (mod_init). */
int vcon_notify_init(const str *token, const str *root);

mi_response_t *mi_vcon_media(const mi_params_t *params, struct mi_handler *h);

#endif
