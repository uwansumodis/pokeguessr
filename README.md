# PokeGuessr

A GeoGuessr-style guessing game for PokeMMO. See a zoomed-in screenshot, pick the region, then pin the spot on the map.

- Casual and Timed modes
- Timed mode is ranked on the leaderboard (coming soon)

Play: https://uwansumodis.github.io/pokeguessr/

## Leaderboard setup (Supabase, free)
1. Supabase → SQL Editor → New query → paste `supabase/setup.sql` → Run (once).
2. Add a player (prints their 8-digit PIN): `select guessr_add_player('IGN');`
3. New PIN for someone: `select guessr_reset_pin('IGN');` · Remove: `select guessr_remove_player('IGN');`
4. Flagged images: Table Editor → `flags`.
