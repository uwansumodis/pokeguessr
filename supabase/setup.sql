-- PokeGuessr leaderboard + PIN sign-in.
-- Run once: Supabase -> SQL Editor -> New query -> paste all of this -> Run.
-- Stores only: IGN, a one-way hash of each PIN, sign-in tokens (hashed), scores, and image flags.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.players(
  id uuid primary key default gen_random_uuid(),
  ign text not null unique,
  pin_hash text not null,
  created_at timestamptz not null default now()
);
create table if not exists public.sessions(
  token_hash text primary key,
  player_id uuid not null references public.players(id) on delete cascade,
  created_at timestamptz not null default now(),
  last_used timestamptz not null default now()
);
create table if not exists public.scores(
  id bigint generated always as identity primary key,
  player_id uuid not null references public.players(id) on delete cascade,
  score int not null check (score between 0 and 25000),
  played_at timestamptz not null default now()
);
create index if not exists scores_played_at_idx on public.scores(played_at);
create index if not exists scores_player_idx on public.scores(player_id);
create table if not exists public.login_fails(at timestamptz not null default now());
create table if not exists public.flags(
  id bigint generated always as identity primary key,
  spot text not null,
  name text,
  reason text not null,
  ign text,
  at timestamptz not null default now(),
  resolved boolean not null default false
);

-- Nobody can read or write these tables directly; everything goes through the functions below.
alter table public.players enable row level security;
alter table public.sessions enable row level security;
alter table public.scores enable row level security;
alter table public.login_fails enable row level security;
alter table public.flags enable row level security;
revoke all on public.players, public.sessions, public.scores, public.login_fails, public.flags from anon, authenticated;

-- ---------- helpers ----------
create or replace function public.guessr_hash(p text) returns text
language sql immutable set search_path = public, extensions as $$
  select encode(digest(coalesce(p, ''), 'sha256'), 'hex')
$$;

create or replace function public.guessr_week_start() returns timestamptz
language sql stable as $$
  select date_trunc('week', now() at time zone 'America/New_York') at time zone 'America/New_York'
$$;

create or replace function public.guessr_new_pin() returns text
language plpgsql volatile set search_path = public, extensions as $$
declare v text;
begin
  loop
    v := lpad(((('x' || encode(gen_random_bytes(4), 'hex'))::bit(32)::bigint) % 100000000)::text, 8, '0');
    exit when not exists (select 1 from players where pin_hash = crypt(v, pin_hash));
  end loop;
  return v;
end $$;

-- ---------- public (called by the game) ----------
create or replace function public.guessr_login(p_pin text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare v_id uuid; v_ign text; v_token text;
begin
  if p_pin is null or p_pin !~ '^\d{6,8}$' then return json_build_object('error', 'wrong_pin'); end if;
  delete from login_fails where at < now() - interval '1 hour';
  if (select count(*) from login_fails where at > now() - interval '10 minutes') >= 20 then
    return json_build_object('error', 'busy');
  end if;
  select id, ign into v_id, v_ign from players where pin_hash = crypt(p_pin, pin_hash) limit 1;
  if v_id is null then
    insert into login_fails default values;
    return json_build_object('error', 'wrong_pin');
  end if;
  v_token := encode(gen_random_bytes(24), 'hex');
  insert into sessions(token_hash, player_id) values (guessr_hash(v_token), v_id);
  delete from sessions where last_used < now() - interval '180 days';
  return json_build_object('token', v_token, 'ign', v_ign);
end $$;

create or replace function public.guessr_me(p_token text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare v_ign text;
begin
  update sessions set last_used = now()
   where token_hash = guessr_hash(p_token) and last_used > now() - interval '180 days';
  select p.ign into v_ign from sessions s join players p on p.id = s.player_id
   where s.token_hash = guessr_hash(p_token) and s.last_used > now() - interval '180 days';
  if v_ign is null then return json_build_object('error', 'signed_out'); end if;
  return json_build_object('ign', v_ign);
end $$;

create or replace function public.guessr_logout(p_token text) returns json
language sql security definer set search_path = public, extensions as $$
  delete from sessions where token_hash = guessr_hash(p_token);
  select json_build_object('ok', true);
$$;

create or replace function public.guessr_submit(p_token text, p_score int) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare v_pid uuid; v_prev int; v_best int; v_rank int;
begin
  select player_id into v_pid from sessions
   where token_hash = guessr_hash(p_token) and last_used > now() - interval '180 days';
  if v_pid is null then return json_build_object('error', 'signed_out'); end if;
  if p_score is null or p_score < 0 or p_score > 25000 then return json_build_object('error', 'bad_score'); end if;
  if exists (select 1 from scores where player_id = v_pid and played_at > now() - interval '30 seconds') then
    return json_build_object('error', 'too_fast');
  end if;
  select max(score) into v_prev from scores where player_id = v_pid and played_at >= guessr_week_start();
  insert into scores(player_id, score) values (v_pid, p_score);
  v_best := greatest(coalesce(v_prev, 0), p_score);
  select count(*) + 1 into v_rank from (
    select max(score) as b from scores where played_at >= guessr_week_start() group by player_id
  ) t where t.b > v_best;
  return json_build_object('rank', v_rank, 'best', v_best, 'new_best', v_prev is null or p_score > v_prev);
end $$;

create or replace function public.guessr_leaderboard(p_period text default 'week')
returns table(ign text, best int, games bigint, last_played timestamptz)
language sql stable security definer set search_path = public, extensions as $$
  select p.ign, max(s.score)::int, count(*), max(s.played_at)
    from scores s join players p on p.id = s.player_id
   where coalesce(p_period, 'week') = 'all' or s.played_at >= guessr_week_start()
   group by p.ign
   order by 2 desc, 4 asc
   limit 100
$$;

create or replace function public.guessr_flag(p_token text, p_spot text, p_name text, p_reason text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare v_ign text;
begin
  if p_spot is null or length(p_spot) > 40
     or p_reason not in ('Wrong location', 'Bad image or crop', 'Too hard', 'Other') then
    return json_build_object('error', 'bad_flag');
  end if;
  if (select count(*) from flags where at > now() - interval '10 minutes') >= 30 then
    return json_build_object('error', 'busy');
  end if;
  select p.ign into v_ign from sessions s join players p on p.id = s.player_id
   where s.token_hash = guessr_hash(p_token);
  insert into flags(spot, name, reason, ign) values (p_spot, left(p_name, 60), p_reason, v_ign);
  return json_build_object('ok', true);
end $$;

-- ---------- admin (run these yourself in the SQL Editor; the game can't call them) ----------
-- Add a player; returns their new 8-digit PIN:      select guessr_add_player('IGN');
-- Give a new PIN (signs them out everywhere):        select guessr_reset_pin('IGN');
-- Remove a player and their scores:                  select guessr_remove_player('IGN');
create or replace function public.guessr_add_player(p_ign text) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare v_pin text;
begin
  if p_ign is null or p_ign !~ '^[A-Za-z0-9_]{2,16}$' then
    raise exception 'IGN must be 2-16 letters, numbers or _';
  end if;
  v_pin := guessr_new_pin();
  insert into players(ign, pin_hash) values (p_ign, crypt(v_pin, gen_salt('bf', 8)));
  return 'PIN for ' || p_ign || ': ' || v_pin;
end $$;

create or replace function public.guessr_reset_pin(p_ign text) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare v_pin text; v_id uuid;
begin
  select id into v_id from players where ign = p_ign;
  if v_id is null then raise exception 'No player named %', p_ign; end if;
  v_pin := guessr_new_pin();
  update players set pin_hash = crypt(v_pin, gen_salt('bf', 8)) where id = v_id;
  delete from sessions where player_id = v_id;
  return 'New PIN for ' || p_ign || ': ' || v_pin;
end $$;

create or replace function public.guessr_remove_player(p_ign text) returns text
language sql security definer set search_path = public as $$
  delete from players where ign = p_ign;
  select 'Removed ' || p_ign;
$$;

-- ---------- who can call what ----------
revoke execute on all functions in schema public from public, anon, authenticated;
grant execute on function
  public.guessr_login(text),
  public.guessr_me(text),
  public.guessr_logout(text),
  public.guessr_submit(text, int),
  public.guessr_leaderboard(text),
  public.guessr_flag(text, text, text, text)
to anon, authenticated;

-- ---------- shiny leaderboard ----------
create table if not exists public.shinies(
  player_id uuid primary key references public.players(id) on delete cascade,
  count int not null default 0 check (count between 0 and 1000),
  updated_at timestamptz not null default now()
);
alter table public.shinies enable row level security;
revoke all on public.shinies from anon, authenticated;

create or replace function public.guessr_shinies_set(p_token text, p_count int) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare v_pid uuid; v_now int;
begin
  select player_id into v_pid from sessions
   where token_hash = guessr_hash(p_token) and last_used > now() - interval '180 days';
  if v_pid is null then return json_build_object('error', 'signed_out'); end if;
  if p_count is null or p_count < 0 or p_count > 1000 then return json_build_object('error', 'bad_count'); end if;
  insert into shinies(player_id, count) values (v_pid, p_count)
  on conflict (player_id) do update
    set count = excluded.count, updated_at = now()
    where shinies.count < excluded.count;
  select count into v_now from shinies where player_id = v_pid;
  return json_build_object('count', v_now);
end $$;

create or replace function public.guessr_shiny_board()
returns table(ign text, shinies int, last_caught timestamptz)
language sql stable security definer set search_path = public, extensions as $$
  select p.ign, s.count, s.updated_at
    from shinies s join players p on p.id = s.player_id
   where s.count > 0
   order by 2 desc, 3 asc
   limit 100
$$;

revoke execute on function public.guessr_shinies_set(text, int), public.guessr_shiny_board() from public;
grant execute on function public.guessr_shinies_set(text, int), public.guessr_shiny_board() to anon, authenticated;

-- ---------- daily leaderboard ----------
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
