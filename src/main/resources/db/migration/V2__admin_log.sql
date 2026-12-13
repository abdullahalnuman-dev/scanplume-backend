-- What admins changed. It holds no names or emails: those are looked up, so deleting an account removes them here too.
create table admin_log (
  id uuid primary key,
  at timestamptz not null,
  admin_id uuid references users(id) on delete set null,
  target_id uuid references users(id) on delete set null,
  action varchar(40) not null,
  detail varchar(500) not null default ''
);
create index admin_log_at_idx on admin_log (at desc);
create index admin_log_target_idx on admin_log (target_id);
create index users_last_seen_idx on users (last_seen_at desc);
