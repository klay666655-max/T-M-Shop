create table if not exists public.seller_subscriptions (
  seller_id uuid primary key references auth.users(id) on delete cascade,
  starts_at timestamptz not null default now(),
  expires_at timestamptz not null,
  status text not null default 'active' check (status in ('active','suspended'))
);
create table if not exists public.seller_subscription_payments (
  id uuid primary key default gen_random_uuid(),
  seller_id uuid not null references auth.users(id) on delete cascade,
  plan_months smallint not null check (plan_months in (1,3,6,12)),
  amount numeric(10,2) not null check (amount > 0),
  payment_method text not null check (payment_method in ('alif','dc')),
  status text not null default 'pending' check (status in ('pending','confirmed','rejected')),
  created_at timestamptz not null default now(),
  confirmed_at timestamptz,
  confirmed_by uuid references auth.users(id) on delete set null,
  constraint seller_subscription_payment_amount_check check (amount = plan_months * 30)
);
create index if not exists seller_subscription_payments_status_created_idx on public.seller_subscription_payments(status, created_at desc);
create index if not exists seller_subscription_payments_seller_created_idx on public.seller_subscription_payments(seller_id, created_at desc);

alter table public.seller_subscriptions enable row level security;
alter table public.seller_subscription_payments enable row level security;
grant select, insert, update on public.seller_subscriptions to authenticated;
grant select, insert, update on public.seller_subscription_payments to authenticated;

create policy "Sellers can read own subscription" on public.seller_subscriptions
  for select to authenticated
  using (seller_id = (select auth.uid()) and (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
create policy "Owner manages seller subscriptions" on public.seller_subscriptions
  for all to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'owner')
  with check ((auth.jwt() -> 'app_metadata' ->> 'role') = 'owner');

create policy "Sellers read own subscription payments" on public.seller_subscription_payments
  for select to authenticated
  using (seller_id = (select auth.uid()) and (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
create policy "Sellers request own subscription payments" on public.seller_subscription_payments
  for insert to authenticated
  with check (seller_id = (select auth.uid()) and (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin'
    and status = 'pending' and confirmed_at is null and confirmed_by is null and amount = plan_months * 30);
create policy "Owner manages seller subscription payments" on public.seller_subscription_payments
  for all to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'owner')
  with check ((auth.jwt() -> 'app_metadata' ->> 'role') = 'owner');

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
  insert into public.seller_subscriptions(seller_id, starts_at, expires_at, status)
    values (v_payment.seller_id, coalesce(v_start, now()), v_new_expiry, 'active')
    on conflict (seller_id) do update set expires_at = excluded.expires_at, status = 'active';
  update public.seller_subscription_payments
    set status = 'confirmed', confirmed_at = now(), confirmed_by = (select auth.uid())
    where id = p_payment_id;
  return v_new_expiry;
end;
$$;
revoke all on function public.confirm_seller_subscription_payment(uuid) from public, anon;
grant execute on function public.confirm_seller_subscription_payment(uuid) to authenticated;

-- Transition period: current sellers keep access for 30 days after this feature is introduced.
insert into public.seller_subscriptions(seller_id, starts_at, expires_at, status)
select id, now(), now() + interval '30 days', 'active' from auth.users
where raw_app_meta_data ->> 'role' = 'admin'
on conflict (seller_id) do nothing;

drop policy if exists "Sellers can read their own products" on public.products;
create policy "Sellers can read their own products" on public.products for select to authenticated
  using (owner_id = (select auth.uid()) and (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin'
    and exists (select 1 from public.seller_subscriptions s where s.seller_id = (select auth.uid()) and s.status = 'active' and s.expires_at > now()));
drop policy if exists "Sellers can add their own products for review" on public.products;
create policy "Sellers can add their own products for review" on public.products for insert to authenticated
  with check ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin' and owner_id = (select auth.uid())
    and approval_status = 'pending' and exists (select 1 from public.seller_subscriptions s where s.seller_id = (select auth.uid()) and s.status = 'active' and s.expires_at > now()));
drop policy if exists "Sellers can update their own products for review" on public.products;
create policy "Sellers can update their own products for review" on public.products for update to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin' and owner_id = (select auth.uid())
    and exists (select 1 from public.seller_subscriptions s where s.seller_id = (select auth.uid()) and s.status = 'active' and s.expires_at > now()))
  with check ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin' and owner_id = (select auth.uid())
    and approval_status = 'pending' and exists (select 1 from public.seller_subscriptions s where s.seller_id = (select auth.uid()) and s.status = 'active' and s.expires_at > now()));
drop policy if exists "Sellers can delete their own products" on public.products;
create policy "Sellers can delete their own products" on public.products for delete to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin' and owner_id = (select auth.uid())
    and exists (select 1 from public.seller_subscriptions s where s.seller_id = (select auth.uid()) and s.status = 'active' and s.expires_at > now()));

drop policy if exists "Sellers can read their own public contacts" on public.seller_public_contacts;
create policy "Sellers can read their own public contacts" on public.seller_public_contacts for select to authenticated
  using (seller_id = (select auth.uid()) and (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin'
    and exists (select 1 from public.seller_subscriptions s where s.seller_id = (select auth.uid()) and s.status = 'active' and s.expires_at > now()));
drop policy if exists "Sellers can insert their own public contacts" on public.seller_public_contacts;
create policy "Sellers can insert their own public contacts" on public.seller_public_contacts for insert to authenticated
  with check (seller_id = (select auth.uid()) and (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin'
    and exists (select 1 from public.seller_subscriptions s where s.seller_id = (select auth.uid()) and s.status = 'active' and s.expires_at > now()));
drop policy if exists "Sellers can update their own public contacts" on public.seller_public_contacts;
create policy "Sellers can update their own public contacts" on public.seller_public_contacts for update to authenticated
  using (seller_id = (select auth.uid()) and (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin'
    and exists (select 1 from public.seller_subscriptions s where s.seller_id = (select auth.uid()) and s.status = 'active' and s.expires_at > now()))
  with check (seller_id = (select auth.uid()) and (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin'
    and exists (select 1 from public.seller_subscriptions s where s.seller_id = (select auth.uid()) and s.status = 'active' and s.expires_at > now()));
