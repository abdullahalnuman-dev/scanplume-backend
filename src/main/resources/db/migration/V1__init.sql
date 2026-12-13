create table users (
  id uuid primary key,
  username varchar(30) not null unique,
  email varchar(254) not null unique,
  email_verified boolean not null default false,
  password_hash varchar(100),
  google_sub varchar(64) unique,
  display_name varchar(80) not null,
  role varchar(10) not null default 'USER',
  plan varchar(10) not null default 'FREE',
  premium_until timestamptz,
  enabled boolean not null default true,
  created_at timestamptz not null,
  last_seen_at timestamptz not null
);
create index users_created_idx on users (created_at desc);

create table refresh_tokens (
  id uuid primary key,
  user_id uuid not null references users(id) on delete cascade,
  family_id uuid not null,
  token_hash varchar(64) not null unique,
  expires_at timestamptz not null,
  revoked_at timestamptz
);
create index refresh_tokens_user_idx on refresh_tokens (user_id);
create index refresh_tokens_family_idx on refresh_tokens (family_id);

create table password_resets (
  user_id uuid primary key references users(id) on delete cascade,
  code_hash varchar(64) not null,
  expires_at timestamptz not null,
  attempts int not null default 0
);

-- One row. The app reads it at start and keeps the last copy for offline use.
create table app_config (
  id int primary key check (id = 1),
  ads_enabled boolean not null,
  actions_between_interstitials int not null,
  min_seconds_between_interstitials int not null,
  quiet_seconds_after_reward int not null,
  max_interstitials_per_day int not null,
  grace_actions int not null,
  min_supported_version int not null
);
insert into app_config values (1, true, 3, 180, 120, 8, 2, 1);
