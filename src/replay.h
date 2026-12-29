/* ======================================================================= */
/* This is free and unencumbered software released into the public domain. */
/*                    Written by hexangel in 2024-2026.                    */
/* ======================================================================= */
#ifndef REPLAY_H_SENTRY
#define REPLAY_H_SENTRY

#include <stdint.h>

/* Anti-replay window
 *
 * Sequence number = unix time (high 32 bits) + in-second packet counter
 * (low 32 bits), placed inside the encrypted payload, so it is
 * authenticated by the packet mac. Time base makes the numbering
 * restart-safe: after reboot the sender produces higher numbers than
 * before, and a fresh empty receiver window accepts the first packet.
 *
 * Receiver accepts a packet when its sequence number:
 *   - is not older / newer than REPLAY_MAX_AGE seconds (freshness),
 *   - is inside the sliding window of last REPLAY_WINDOW numbers,
 *   - was not seen before (bitmap check). */

#define REPLAY_MAX_AGE 300  /* seconds, tolerable clock skew */
#define REPLAY_WINDOW 1024  /* replay window size in numbers */
#define SLOTSIZE 64
#define BITMAP_SIZE (REPLAY_WINDOW / SLOTSIZE)
#define BITMAP_MASK (BITMAP_SIZE - 1)

typedef uint64_t replay_seq_t;
typedef uint64_t replay_slot_t;

struct replay_window {
	replay_seq_t  last_seq;
	replay_slot_t bitmap[BITMAP_SIZE];
};

/* Reset window to the empty state: any first packet passing the
 * freshness check: |now - seq_time| <= REPLAY_MAX_AGE
 * is accepted and pushes the window forward */
void replay_window_init(struct replay_window *w);

/* Check sequence number and mark it seen.
 * Returns 0 to accept, 1 to reject (stale, below window or duplicate) */
int replay_check(struct replay_window *w, replay_seq_t seq);

/* Get initial sequence number */
replay_seq_t init_seq(uint32_t rnd);

/* Get next sequence number */
replay_seq_t next_seq(replay_seq_t *last_seq);

#endif /* REPLAY_H_SENTRY */
