alter table public.seller_subscriptions
  add column if not exists is_trial boolean not null default false,
  add column if not exists trial_started_at timestamptz;

-- Give every newly-created seller one free calendar month. This also catches
-- seller accounts whose role is assigned immediately after auth.users creation.
create or replace function public.start_seller_trial_on_user_change()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, auth
as $$
begin
  if new.raw_app_meta_data ->> 'role' = 'admin'
     and (
       tg_op = 'INSERT'
       or coalesce(old.raw_app_meta_data ->> 'role', '') <> 'admin'
     ) then
    insert into public.seller_subscriptions
      (seller_id, starts_at, expires_at, status, is_trial, trial_started_at)
    values
      (new.id, now(), now() + interval '1 month', 'active', true, now())
    on conflict (seller_id) do nothing;
  end if;
  return new;
end;
$$;

revoke all on function public.start_seller_trial_on_user_change() from public, anon, authenticated;
drop trigger if exists start_seller_trial_after_user_insert on auth.users;
create trigger start_seller_trial_after_user_insert
  after insert or update of raw_app_meta_data on auth.users
  for each row execute function public.start_seller_trial_on_user_change();

-- Existing seller accounts already received the initial 30-day transition period.
update public.seller_subscriptions s
set is_trial = true,
    trial_started_at = coalesce(trial_started_at, starts_at)
where not exists (
  select 1 from public.seller_subscription_payments p
  where p.seller_id = s.seller_id and p.status = 'confirmed'
)
and s.status = 'active';

create or replace function public.confirm_seller_subscription_payment(p_payment_id uuid)
returns timestamptz language plpgsql security invoker
set search_path = pg_catalog, public
as $$
declare
  v_payment public.seller_subscription_payments%rowtype;
  v_current_expiry timestamptz;
  v_new_expiry timestamptz;
  v_start timestamptz;
begin
  if coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') <> 'owner' then
    raise exception 'Только владелец может подтверждать оплату подписки.' using errcode = '42501';
  end if;
  select * into v_payment from public.seller_subscription_payments
    where id = p_payment_id and status = 'pending' for update;
  if not found then raise exception 'Заявка не найдена или уже обработана.' using errcode = 'P0002'; end if;
  select starts_at, expires_at into v_start, v_current_expiry
    from public.seller_subscriptions where seller_id = v_payment.seller_id for update;
  v_new_expiry := greatest(coalesce(v_current_expiry, now()), now()) + make_interval(months => v_payment.plan_months);
  insert into public.seller_subscriptions(seller_id, starts_at, expires_at, status, is_trial, trial_started_at)
    values (v_payment.seller_id, coalesce(v_start, now()), v_new_expiry, 'active', false, null)
    on conflict (seller_id) do update
      set expires_at = excluded.expires_at, status = 'active', is_trial = false, trial_started_at = null;
  update public.seller_subscription_payments
    set status = 'confirmed', confirmed_at = now(), confirmed_by = (select auth.uid())
    where id = p_payment_id;
  return v_new_expiry;
end;
$$;
revoke all on function public.confirm_seller_subscription_payment(uuid) from public, anon;
grant execute on function public.confirm_seller_subscription_payment(uuid) to authenticated;
