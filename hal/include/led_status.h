/*
 * Copyright (c) 2026
 *
 * Hochschule Offenburg, University of Applied Sciences
 * Institute for reliable Embedded Systems
 * and Communications Electronic (ivESK)
 *
 * This file is licensed as described in the "LICENSE" file
 * included within the root folder of this work.
 */

#ifndef LED_STATUS_H
#define LED_STATUS_H

#include "spsec_registers.h"
#include <stdbool.h>

// LED status indication for the SPsec state machine. Currently just logs
// the state changes; embedded ports should drive real LEDs here.

// Updates LEDs for the SPsec state (SPsec302 V40 §8.1): not-active red, waiting green blink,
// secure green, warning red+green alternate, configuration green blink.
void led_status_update(spsec_state_t state, bool alert_flag);

// Events shown briefly instead of the state colour (RGB LED): heartbeat blue, time sync broadcast
// taken magenta, time sync broadcast sent yellow.
typedef enum {
  LED_EVENT_HEARTBEAT_SENT = 1,
  LED_EVENT_TIMESYNC_RECEIVED = 2,
  LED_EVENT_TIMESYNC_SENT = 3,
} led_event_t;
void led_status_event(led_event_t event);

signed char led_status_init(void);

void led_status_cleanup(void);

#endif // LED_STATUS_H
