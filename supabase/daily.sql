-- PokeGuessr: daily challenge leaderboard. Run once in Supabase -> SQL Editor (safe to run again).
-- Stores only each player's score for a day. The day is set by the server (US Eastern), and only the first finish counts.
create table if not exists public.daily_scores(
  player_id uuid not null references public.players(id) on delete cascade,
  day date not null,
  score int not null check (score between 0 and 25000),
  at timestamptz not null default now(),
  primary key (player_id, day)
);
alter table public.daily_scores enable row level security;
revoke all on public.daily_scores from anon, authenticated;

create or replace function public.guessr_daily_submit(p_token text, p_score int) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare v_pid uuid; v_day date := (now() at time zone 'America/New_York')::date; v_score int; v_rank int;
begin
  select player_id into v_pid from sessions
   where token_hash = guessr_hash(p_token) and last_used > now() - interval '180 days';
  if v_pid is null then return json_build_object('error', 'signed_out'); end if;
  if p_score is null or p_score < 0 or p_score > 25000 then return json_build_object('error', 'bad_score'); end if;
  insert into daily_scores(player_id, day, score) values (v_pid, v_day, p_score) on conflict do nothing;
  select score into v_score from daily_scores where player_id = v_pid and day = v_day;
  select count(*) + 1 into v_rank from daily_scores where day = v_day and score > v_score;
  return json_build_object('rank', v_rank, 'score', v_score);
end $$;

create or replace function public.guessr_daily_board()
returns table(ign text, score int, at timestamptz)
language sql stable security definer set search_path = public, extensions as $$
  select p.ign, d.score, d.at
    from daily_scores d join players p on p.id = d.player_id
   where d.day = (now() at time zone 'America/New_York')::date
   order by d.score desc, d.at asc
   limit 100
$$;

revoke execute on function public.guessr_daily_submit(text, int), public.guessr_daily_board() from public;
grant execute on function public.guessr_daily_submit(text, int), public.guessr_daily_board() to anon, authenticated;
