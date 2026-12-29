/* ======================================================================= */
/* This is free and unencumbered software released into the public domain. */
/*                    Written by hexangel in 2024-2026.                    */
/* ======================================================================= */
#include <string.h>

#include "replay.h"
#include "logger.h"
#include "helper.h"

static replay_seq_t seq_now(void)
{
	time_t now = get_unix_time();
	return now > 0 ? (replay_seq_t)now : 0;
}

static replay_slot_t keep_mask(unsigned int pos)
{
	return (((replay_slot_t)1 << pos) - 1) | ((replay_slot_t)1 << pos);
}

void replay_window_init(struct replay_window *w)
{
	w->last_seq = 0;
	memset(w->bitmap, 0, sizeof(w->bitmap));
}

int replay_check(struct replay_window *w, replay_seq_t seq)
{
	replay_seq_t seq_time = seq >> 32;
	replay_seq_t now = seq_now();
	replay_slot_t bit = 1;
	size_t idx;

	if (now - seq_time + REPLAY_MAX_AGE > 2 * REPLAY_MAX_AGE) {
		log_mesg(log_lvl_normal, "replay_check: clock out of sync");
		return 1;
	}

	if (seq + REPLAY_WINDOW <= w->last_seq) {
		log_mesg(log_lvl_normal, "replay_check: below the window");
		return 1;
	}

	idx = seq / SLOTSIZE;
	bit <<= seq % SLOTSIZE;

	if (seq > w->last_seq) {
		if (seq - w->last_seq >= REPLAY_WINDOW) {
			memset(w->bitmap, 0, sizeof(w->bitmap));
		} else {
			size_t i, old_idx = w->last_seq / SLOTSIZE;
			replay_slot_t mask = keep_mask(w->last_seq % SLOTSIZE);

			w->bitmap[old_idx & BITMAP_MASK] &= mask;
			for (i = old_idx + 1; i <= idx; i++)
				w->bitmap[i & BITMAP_MASK] = 0;
		}
		w->bitmap[idx & BITMAP_MASK] |= bit;
		w->last_seq = seq;
		return 0;
	}

	if (w->bitmap[idx & BITMAP_MASK] & bit) {
		log_mesg(log_lvl_normal, "replay_check: seq no duplicate");
		return 1;
	}
	w->bitmap[idx & BITMAP_MASK] |= bit;
	return 0;
}

replay_seq_t init_seq(uint32_t rnd)
{
	return (seq_now() << 32) | 0x80000000U | (rnd & 0x7fffffffU);
}

replay_seq_t next_seq(replay_seq_t *last_seq)
{
	replay_seq_t seq = seq_now() << 32;

	/* more than one packet per second or clock stepped back */
	if (seq <= *last_seq)
		seq = *last_seq + 1;
	*last_seq = seq;
	return seq;
}
